"""Validation tests for deployment manifests and integration documentation."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DEPLOY = ROOT / "deploy"


def _load_yaml(path: Path):
    return list(yaml.safe_load_all(path.read_text(encoding="utf-8")))


def test_dockerfile_and_compose_integration_assets():
    """Production web image and Compose stack define secure services."""
    dockerfile = (DEPLOY / "docker" / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM python:3.12-slim AS builder" in dockerfile
    assert "FROM python:3.12-slim AS runtime" in dockerfile
    assert "USER 10001:10001" in dockerfile
    assert "HEALTHCHECK" in dockerfile
    assert "/api/health" in dockerfile
    assert "XDG_STATE_HOME=/var/lib/nadzoring/state" in dockerfile
    assert 'ENTRYPOINT ["nadzoring"]' in dockerfile
    assert '"web", "serve", "--host", "0.0.0.0"' in dockerfile
    assert "--allow-remote" in dockerfile and "--cookie-secure" in dockerfile

    compose_path = DEPLOY / "docker-compose.yml"
    docs = _load_yaml(compose_path)
    assert len(docs) == 1
    compose = docs[0]
    services = compose["services"]
    assert {"dashboard", "nginx", "prometheus", "grafana"} <= set(services)
    dashboard = services["dashboard"]
    assert dashboard["build"]["dockerfile"] == "deploy/docker/Dockerfile"
    assert dashboard["read_only"] is True
    assert dashboard["cap_drop"] == ["ALL"]
    assert "NET_RAW" in dashboard["cap_add"]
    assert "no-new-privileges:true" in dashboard["security_opt"]
    assert dashboard["environment"]["NADZORING_METRICS_TOKEN_FILE"] == "/run/secrets/metrics_token"
    assert "metrics_token" in dashboard["secrets"]
    assert "metrics_token" in compose["secrets"]
    assert "/api/health" in " ".join(dashboard["healthcheck"]["test"])
    assert services["nginx"]["depends_on"]["dashboard"]["condition"] == "service_healthy"
    assert "80:80" in services["nginx"]["ports"]
    assert "443:443" in services["nginx"]["ports"]
    assert services["dashboard"].get("ports") is None
    assert "metrics_token" in services["prometheus"]["secrets"]
    assert "127.0.0.1:9090:9090" in services["prometheus"]["ports"]
    assert "127.0.0.1:3000:3000" in services["grafana"]["ports"]
    assert "./grafana/provisioning:/etc/grafana/provisioning:ro" in services["grafana"]["volumes"]
    assert services["grafana"]["environment"]["GF_AUTH_ANONYMOUS_ENABLED"] == "false"
    assert services["grafana"]["environment"]["GF_USERS_ALLOW_SIGN_UP"] == "false"


def test_nginx_configuration_hardening():
    """Nginx terminates TLS, forwards proxy headers and bounds request limits."""
    config = (DEPLOY / "nginx" / "nadzoring.conf").read_text(encoding="utf-8")
    assert "server_tokens off;" in config
    assert "return 301 https://$host$request_uri;" in config
    assert "listen 443 ssl;" in config
    assert "ssl_certificate     /etc/nginx/certs/fullchain.pem;" in config
    assert "ssl_protocols TLSv1.2 TLSv1.3;" in config
    assert "Strict-Transport-Security" in config
    assert "X-Content-Type-Options" in config
    assert "X-Frame-Options" in config
    assert "client_max_body_size 1m;" in config
    assert "proxy_pass http://nadzoring_dashboard;" in config
    assert "proxy_set_header Host $host;" in config
    assert "X-Forwarded-For" in config and "X-Forwarded-Proto" in config
    assert "proxy_read_timeout 650s;" in config
    assert "location /metrics" in config
    assert "upstream nadzoring_dashboard" in config


def test_prometheus_and_grafana_provisioning():
    """Prometheus scrape config and Grafana provisioning match dashboard metrics."""
    prometheus = _load_yaml(DEPLOY / "prometheus" / "prometheus.yml")[0]
    jobs = {job["job_name"]: job for job in prometheus["scrape_configs"]}
    nadzoring_job = jobs["nadzoring"]
    assert nadzoring_job["metrics_path"] == "/metrics"
    assert nadzoring_job["scheme"] == "http"
    assert nadzoring_job["authorization"]["type"] == "Bearer"
    assert nadzoring_job["authorization"]["credentials_file"] == "/run/secrets/metrics_token"
    assert nadzoring_job["static_configs"][0]["targets"] == ["dashboard:8765"]
    assert nadzoring_job["static_configs"][0]["labels"]["service"] == "nadzoring"

    datasource = _load_yaml(DEPLOY / "grafana" / "provisioning" / "datasources" / "prometheus.yml")[0]
    assert datasource["datasources"][0]["type"] == "prometheus"
    assert datasource["datasources"][0]["url"] == "http://prometheus:9090"
    assert datasource["datasources"][0]["isDefault"] is True
    dashboard_provider = _load_yaml(DEPLOY / "grafana" / "provisioning" / "dashboards" / "nadzoring.yml")[0]
    provider = dashboard_provider["providers"][0]
    assert provider["type"] == "file"
    assert provider["options"]["path"] == "/var/lib/grafana/dashboards"
    assert provider["disableDeletion"] is True

    dashboard = json.loads((DEPLOY / "grafana" / "dashboards" / "nadzoring-overview.json").read_text(encoding="utf-8"))
    assert dashboard["uid"] == "nadzoring-overview"
    assert dashboard["schemaVersion"] == 39
    assert dashboard["refresh"] == "30s"
    assert any(item["name"] == "DS_PROMETHEUS" for item in dashboard["templating"]["list"])
    expressions = [
        target["expr"]
        for panel in dashboard["panels"]
        for target in panel.get("targets", [])
    ]
    combined = " ".join(expressions)
    for metric in (
        "nadzoring_commands_available",
        "nadzoring_runs_total",
        "nadzoring_runs_recent_success_ratio",
        "nadzoring_history_observations_total",
        "nadzoring_observation_latency_avg_milliseconds",
        "nadzoring_observation_latency_p95_milliseconds",
        "nadzoring_observation_success_ratio",
        "nadzoring_history_status_total",
        "nadzoring_monitoring_widget_samples",
        "nadzoring_monitoring_widget_enabled",
        "nadzoring_monitoring_widget_running",
    ):
        assert metric in combined
    assert all(panel.get("datasource", {}).get("uid") in {"${DS_PROMETHEUS}", "-- Grafana --"} for panel in dashboard["panels"])


def test_kubernetes_manifests_are_secure_and_complete():
    """Kubernetes manifests include probes, hardening, storage, ingress and monitoring."""
    documents = _load_yaml(DEPLOY / "kubernetes" / "nadzoring.yaml")
    by_kind = {doc["kind"]: doc for doc in documents if isinstance(doc, dict)}
    assert {"Namespace", "ConfigMap", "PersistentVolumeClaim", "Deployment", "Service", "Ingress", "NetworkPolicy"} <= set(by_kind)
    assert by_kind["Namespace"]["metadata"]["name"] == "nadzoring"
    config = by_kind["ConfigMap"]["data"]["nadzoring.toml"]
    assert "cookie_secure = true" in config
    assert "metrics_enabled = true" in config

    deployment = by_kind["Deployment"]
    assert deployment["spec"]["replicas"] == 1
    assert deployment["spec"]["strategy"]["type"] == "Recreate"
    pod_spec = deployment["spec"]["template"]["spec"]
    assert pod_spec["securityContext"]["runAsNonRoot"] is True
    assert pod_spec["securityContext"]["seccompProfile"]["type"] == "RuntimeDefault"
    assert pod_spec["automountServiceAccountToken"] is False
    container = pod_spec["containers"][0]
    assert container["args"][:3] == ["web", "serve", "--host"]
    assert "--allow-remote" in container["args"] and "--cookie-secure" in container["args"]
    security = container["securityContext"]
    assert security["readOnlyRootFilesystem"] is True
    assert security["allowPrivilegeEscalation"] is False
    assert security["capabilities"]["drop"] == ["ALL"]
    assert "NET_RAW" in security["capabilities"]["add"]
    for probe in ("readinessProbe", "livenessProbe", "startupProbe"):
        assert container[probe]["httpGet"]["path"] == "/api/health"
        assert container[probe]["httpGet"]["port"] == "http"
    env = {item["name"]: item for item in container["env"]}
    assert env["NADZORING_METRICS_TOKEN"]["valueFrom"]["secretKeyRef"]["name"] == "nadzoring-metrics"
    mounts = {item["name"]: item for item in container["volumeMounts"]}
    assert mounts["state"]["mountPath"] == "/var/lib/nadzoring/state"
    assert mounts["auth"]["readOnly"] is True
    assert mounts["tmp"]["mountPath"] == "/tmp"
    assert any(volume.get("persistentVolumeClaim", {}).get("claimName") == "nadzoring-state" for volume in pod_spec["volumes"])

    service = by_kind["Service"]
    assert service["spec"]["selector"] == {"app": "nadzoring"}
    assert service["spec"]["ports"][0]["targetPort"] == "http"
    ingress = by_kind["Ingress"]
    assert ingress["spec"]["tls"][0]["secretName"] == "nadzoring-tls"
    assert ingress["spec"]["rules"][0]["host"] == "nadzoring.example.com"
    annotations = ingress["metadata"]["annotations"]
    assert annotations["nginx.ingress.kubernetes.io/proxy-body-size"] == "1m"
    policy = by_kind["NetworkPolicy"]
    assert policy["spec"]["podSelector"]["matchLabels"] == {"app": "nadzoring"}
    assert policy["spec"]["ingress"][0]["ports"][0]["port"] == 8765

    monitor = _load_yaml(DEPLOY / "kubernetes" / "servicemonitor.yaml")[0]
    assert monitor["kind"] == "ServiceMonitor"
    assert monitor["spec"]["selector"]["matchLabels"] == {"app": "nadzoring"}
    endpoint = monitor["spec"]["endpoints"][0]
    assert endpoint["path"] == "/metrics"
    assert endpoint["port"] == "http"
    assert endpoint["bearerTokenSecret"] == {"name": "nadzoring-metrics", "key": "token"}


def test_systemd_unit_and_deployment_documentation():
    """The systemd unit is hardened and deployment docs cover all integrations."""
    unit = (DEPLOY / "systemd" / "nadzoring-web.service").read_text(encoding="utf-8")
    for directive in (
        "User=nadzoring",
        "NoNewPrivileges=true",
        "ProtectSystem=strict",
        "ProtectHome=true",
        "PrivateTmp=true",
        "RestrictAddressFamilies=",
        "NADZORING_METRICS_TOKEN_FILE=",
        "ExecStart=",
        "web serve --host 127.0.0.1 --port 8765 --cookie-secure",
        "ReadWritePaths=/var/lib/nadzoring/state /var/lib/nadzoring/reports",
    ):
        assert directive in unit

    guide = (ROOT / "docs" / "source" / "deployment.rst").read_text(encoding="utf-8")
    for keyword in (
        "Docker Compose",
        "Nginx",
        "Prometheus",
        "Grafana",
        "Kubernetes",
        "systemd",
        "NADZORING_METRICS_TOKEN",
        "NADZORING_METRICS_TOKEN_FILE",
        "ServiceMonitor",
        "NetworkPolicy",
        "Backup, upgrade and troubleshooting",
    ):
        assert keyword in guide
    assert "deploy/docker/Dockerfile" in guide
    assert "deploy/docker-compose.yml" in guide
    assert "deploy/kubernetes/nadzoring.yaml" in guide
    assert "deploy/systemd/nadzoring-web.service" in guide

    index = (ROOT / "docs" / "source" / "index.rst").read_text(encoding="utf-8")
    assert "\n   deployment\n" in index
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "docs/source/deployment.rst" in readme
    assert "[`deploy/`](deploy/)" in readme
    docker_md = (ROOT / "Docker.md").read_text(encoding="utf-8")
    assert "docs/source/deployment.rst" in docker_md
    assert "NADZORING_METRICS_TOKEN" in docker_md
