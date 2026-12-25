"""Built-in portable pipeline templates shipped with the dashboard."""

from __future__ import annotations

import copy
from typing import Any

PIPELINE_TEMPLATES: tuple[dict[str, Any], ...] = (
    {
        "id": "dns-audit",
        "name": "DNS & IDN audit",
        "description": "Resolve common records and validate TLS for a domain",
        "document": {
            "version": 1,
            "name": "DNS & IDN audit",
            "description": "Resolve DNS records, check IDN handling and validate TLS",
            "stop_on_error": True,
            "timeout": 60.0,
            "inputs": {"domain": "example.com"},
            "variables": {"source": "template:dns-audit"},
            "stages": [
                {
                    "name": "DNS",
                    "description": "Resolve records and validate IDN names",
                    "steps": [
                        {
                            "id": "resolve",
                            "label": "Resolve DNS records",
                            "command": "dns resolve",
                            "values": {
                                "domains": ["{{inputs.domain}}"],
                                "record_types": ["A", "AAAA", "MX", "TXT"],
                            },
                            "artifacts": [
                                {"name": "dns-resolve.txt", "content": "{{steps.resolve.stdout}}"},
                            ],
                        },
                        {
                            "id": "idn",
                            "label": "Check IDN names",
                            "command": "dns idn",
                            "values": {"names": ["{{inputs.domain}}"]},
                            "condition": "{{steps.resolve.ok}} == true",
                        },
                    ],
                },
                {
                    "name": "TLS",
                    "description": "Validate certificate details",
                    "steps": [
                        {
                            "id": "tls",
                            "label": "Check TLS certificate",
                            "command": "security check-ssl",
                            "values": {"domains": ["{{inputs.domain}}"], "days_before": 30},
                            "artifacts": [
                                {"name": "tls-summary.json", "content": "{{steps.tls.stdout}}"},
                            ],
                        },
                    ],
                },
            ],
        },
    },
    {
        "id": "web-health",
        "name": "Web health check",
        "description": "Check HTTP status, headers and HSTS for a URL",
        "document": {
            "version": 1,
            "name": "Web health check",
            "description": "Check HTTP status, security headers and HSTS",
            "stop_on_error": False,
            "timeout": 45.0,
            "inputs": {"url": "https://example.com"},
            "variables": {"source": "template:web-health"},
            "stages": [
                {
                    "name": "Reachability",
                    "description": "Confirm the endpoint responds",
                    "steps": [
                        {
                            "id": "status",
                            "label": "HTTP status",
                            "command": "http status",
                            "values": {"urls": ["{{inputs.url}}"], "cycles": 1},
                        },
                    ],
                },
                {
                    "name": "Security",
                    "description": "Inspect headers and HSTS",
                    "steps": [
                        {
                            "id": "headers",
                            "label": "Security headers",
                            "command": "security check-headers",
                            "values": {"urls": ["{{inputs.url}}"]},
                            "condition": "{{steps.status.ok}} == true",
                        },
                        {
                            "id": "hsts",
                            "label": "HSTS policy",
                            "command": "security check-hsts",
                            "values": {"urls": ["{{inputs.url}}"]},
                            "condition": "{{steps.status.ok}} == true",
                        },
                    ],
                },
            ],
        },
    },
    {
        "id": "network-baseline",
        "name": "Network baseline",
        "description": "Ping a matrix of hosts and capture interface configuration",
        "document": {
            "version": 1,
            "name": "Network baseline",
            "description": "Ping multiple targets with matrix expansion and record local interfaces",
            "stop_on_error": False,
            "timeout": 30.0,
            "inputs": {"hosts": ["127.0.0.1", "localhost"]},
            "variables": {"source": "template:network-baseline"},
            "stages": [
                {
                    "name": "Baseline",
                    "description": "Collect reachability and local interface data",
                    "steps": [
                        {
                            "id": "ping",
                            "label": "Ping target",
                            "command": "network-base ping",
                            "values": {"addresses": ["{{matrix.host}}"]},
                            "matrix": {"host": ["127.0.0.1", "localhost"]},
                        },
                        {
                            "id": "interface",
                            "label": "Local interfaces",
                            "command": "network-base interface",
                            "artifacts": [
                                {"name": "interfaces.txt", "content": "{{steps.interface.stdout}}"},
                            ],
                        },
                    ],
                },
            ],
        },
    },
    {
        "id": "crypto-handshake",
        "name": "Cryptographic handshake",
        "description": "Generate key material, a self-signed certificate and integrity hashes",
        "document": {
            "version": 1,
            "name": "Cryptographic handshake",
            "description": "Generate local key material, certificate, secure randomness and hashes",
            "stop_on_error": True,
            "timeout": 60.0,
            "inputs": {"domain": "example.local", "message": "Nadzoring secure handshake"},
            "variables": {"source": "template:crypto-handshake"},
            "stages": [
                {
                    "name": "Key material",
                    "description": "Generate a signing SSH key and a self-signed certificate",
                    "steps": [
                        {
                            "id": "ssh",
                            "label": "Generate SSH key pair",
                            "command": "crypto ssh-keygen",
                            "values": {"algorithm": "ed25519", "comment": "{{inputs.domain}}"},
                            "artifacts": [
                                {"name": "ssh-fingerprint.txt", "content": "{{steps.ssh.data.0.fingerprint}}"},
                            ],
                        },
                        {
                            "id": "cert",
                            "label": "Create self-signed certificate",
                            "command": "crypto cert-create",
                            "values": {
                                "common_name": "{{inputs.domain}}",
                                "san": ["{{inputs.domain}}"],
                                "days": 90,
                                "algorithm": "ec",
                                "curve": "secp256r1",
                                "hash_algorithm": "sha256",
                            },
                        },
                    ],
                },
                {
                    "name": "Integrity",
                    "description": "Hash the message and generate secure random bytes",
                    "steps": [
                        {
                            "id": "hash",
                            "label": "Hash the message",
                            "command": "security hash",
                            "values": {"value": "{{inputs.message}}", "algorithm": "sha256"},
                            "condition": "{{steps.cert.ok}} == true",
                        },
                        {
                            "id": "random",
                            "label": "Generate random bytes",
                            "command": "crypto random",
                            "values": {"num_bytes": 32, "encoding": "hex"},
                            "artifacts": [
                                {"name": "random-hex.txt", "content": "{{steps.random.stdout}}"},
                            ],
                        },
                    ],
                },
            ],
        },
    },
    {
        "id": "crypto-audit",
        "name": "Crypto policy audit",
        "description": "Inspect a certificate, audit TLS and check SSH banner for a host",
        "document": {
            "version": 1,
            "name": "Crypto policy audit",
            "description": "TLS policy, SSH banner and random material checks",
            "stop_on_error": False,
            "timeout": 45.0,
            "inputs": {"host": "example.com", "port": 443},
            "variables": {"source": "template:crypto-audit"},
            "stages": [
                {
                    "name": "TLS",
                    "description": "Audit TLS negotiation and certificate policy",
                    "steps": [
                        {
                            "id": "tls",
                            "label": "TLS audit",
                            "command": "crypto tls-audit",
                            "values": {"host": "{{inputs.host}}", "port": 443},
                        },
                    ],
                },
                {
                    "name": "SSH",
                    "description": "Probe the SSH banner",
                    "steps": [
                        {
                            "id": "ssh",
                            "label": "SSH banner",
                            "command": "crypto ssh-banner",
                            "values": {"host": "{{inputs.host}}", "port": 22},
                        },
                    ],
                },
            ],
        },
    },
)


def list_templates() -> list[dict[str, Any]]:
    """Return template summaries safe for API listings."""
    summaries: list[dict[str, Any]] = []
    for template in PIPELINE_TEMPLATES:
        document = template["document"]
        stages = document.get("stages") or []
        steps = sum(len(stage.get("steps") or []) for stage in stages)
        summaries.append({
            "id": template["id"],
            "name": template["name"],
            "description": template["description"],
            "stages": len(stages),
            "steps": steps,
        })
    return summaries


def get_template(template_id: str, *, name: str | None = None) -> dict[str, Any]:
    """Return a deep copy of a template document, optionally renamed.

    Raises:
        ValueError: When the template id is unknown.
        TypeError: When an override name is not a string.
    """
    template = next((item for item in PIPELINE_TEMPLATES if item["id"] == template_id), None)
    if template is None:
        raise ValueError(f"Unknown pipeline template: {template_id}")
    document: dict[str, Any] = copy.deepcopy(template["document"])
    if name is not None:
        if not isinstance(name, str):
            raise TypeError("template name must be a string")
        cleaned = name.strip()
        if cleaned:
            document["name"] = cleaned
    return document
