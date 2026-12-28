"""Built-in portable pipeline templates shipped with the dashboard."""

from __future__ import annotations

import copy
from typing import Any

_ID_KEY: str = "id"
_NAME_KEY: str = "name"
_DESCRIPTION_KEY: str = "description"

PIPELINE_TEMPLATES: tuple[dict[str, Any], ...] = (
    {
        _ID_KEY: "dns-audit",
        _NAME_KEY: "DNS & IDN audit",
        _DESCRIPTION_KEY: "Resolve common records and validate TLS for a domain",
        "document": {
            "version": 1,
            _NAME_KEY: "DNS & IDN audit",
            _DESCRIPTION_KEY: "Resolve DNS records, check IDN handling and validate TLS",
            "stop_on_error": True,
            "timeout": 60.0,
            "inputs": {"domain": "example.com"},
            "variables": {"source": "template:dns-audit"},
            "stages": [
                {
                    _NAME_KEY: "DNS",
                    _DESCRIPTION_KEY: "Resolve records and validate IDN names",
                    "steps": [
                        {
                            _ID_KEY: "resolve",
                            "label": "Resolve DNS records",
                            "command": "dns resolve",
                            "values": {
                                "domains": ["{{inputs.domain}}"],
                                "record_types": ["A", "AAAA", "MX", "TXT"],
                            },
                            "artifacts": [
                                {_NAME_KEY: "dns-resolve.txt", "content": "{{steps.resolve.stdout}}"},
                            ],
                        },
                        {
                            _ID_KEY: "idn",
                            "label": "Check IDN names",
                            "command": "dns idn",
                            "values": {"names": ["{{inputs.domain}}"]},
                            "condition": "{{steps.resolve.ok}} == true",
                        },
                    ],
                },
                {
                    _NAME_KEY: "TLS",
                    _DESCRIPTION_KEY: "Validate certificate details",
                    "steps": [
                        {
                            _ID_KEY: "tls",
                            "label": "Check TLS certificate",
                            "command": "security check-ssl",
                            "values": {"domains": ["{{inputs.domain}}"], "days_before": 30},
                            "artifacts": [
                                {_NAME_KEY: "tls-summary.json", "content": "{{steps.tls.stdout}}"},
                            ],
                        },
                    ],
                },
            ],
        },
    },
    {
        _ID_KEY: "web-health",
        _NAME_KEY: "Web health check",
        _DESCRIPTION_KEY: "Check HTTP status, headers and HSTS for a URL",
        "document": {
            "version": 1,
            _NAME_KEY: "Web health check",
            _DESCRIPTION_KEY: "Check HTTP status, security headers and HSTS",
            "stop_on_error": False,
            "timeout": 45.0,
            "inputs": {"url": "https://example.com"},
            "variables": {"source": "template:web-health"},
            "stages": [
                {
                    _NAME_KEY: "Reachability",
                    _DESCRIPTION_KEY: "Confirm the endpoint responds",
                    "steps": [
                        {
                            _ID_KEY: "status",
                            "label": "HTTP status",
                            "command": "http status",
                            "values": {"urls": ["{{inputs.url}}"], "cycles": 1},
                        },
                    ],
                },
                {
                    _NAME_KEY: "Security",
                    _DESCRIPTION_KEY: "Inspect headers and HSTS",
                    "steps": [
                        {
                            _ID_KEY: "headers",
                            "label": "Security headers",
                            "command": "security check-headers",
                            "values": {"urls": ["{{inputs.url}}"]},
                            "condition": "{{steps.status.ok}} == true",
                        },
                        {
                            _ID_KEY: "hsts",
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
        _ID_KEY: "network-baseline",
        _NAME_KEY: "Network baseline",
        _DESCRIPTION_KEY: "Ping a matrix of hosts and capture interface configuration",
        "document": {
            "version": 1,
            _NAME_KEY: "Network baseline",
            _DESCRIPTION_KEY: "Ping multiple targets with matrix expansion and record local interfaces",
            "stop_on_error": False,
            "timeout": 30.0,
            "inputs": {"hosts": ["127.0.0.1", "localhost"]},
            "variables": {"source": "template:network-baseline"},
            "stages": [
                {
                    _NAME_KEY: "Baseline",
                    _DESCRIPTION_KEY: "Collect reachability and local interface data",
                    "steps": [
                        {
                            _ID_KEY: "ping",
                            "label": "Ping target",
                            "command": "network-base ping",
                            "values": {"addresses": ["{{matrix.host}}"]},
                            "matrix": {"host": ["127.0.0.1", "localhost"]},
                        },
                        {
                            _ID_KEY: "interface",
                            "label": "Local interfaces",
                            "command": "network-base interface",
                            "artifacts": [
                                {_NAME_KEY: "interfaces.txt", "content": "{{steps.interface.stdout}}"},
                            ],
                        },
                    ],
                },
            ],
        },
    },
    {
        _ID_KEY: "crypto-handshake",
        _NAME_KEY: "Cryptographic handshake",
        _DESCRIPTION_KEY: "Generate key material, a self-signed certificate and integrity hashes",
        "document": {
            "version": 1,
            _NAME_KEY: "Cryptographic handshake",
            _DESCRIPTION_KEY: "Generate local key material, certificate, secure randomness and hashes",
            "stop_on_error": True,
            "timeout": 60.0,
            "inputs": {"domain": "example.local", "message": "Nadzoring secure handshake"},
            "variables": {"source": "template:crypto-handshake"},
            "stages": [
                {
                    _NAME_KEY: "Key material",
                    _DESCRIPTION_KEY: "Generate a signing SSH key and a self-signed certificate",
                    "steps": [
                        {
                            _ID_KEY: "ssh",
                            "label": "Generate SSH key pair",
                            "command": "crypto ssh-keygen",
                            "values": {"algorithm": "ed25519", "comment": "{{inputs.domain}}"},
                            "artifacts": [
                                {_NAME_KEY: "ssh-fingerprint.txt", "content": "{{steps.ssh.data.0.fingerprint}}"},
                            ],
                        },
                        {
                            _ID_KEY: "cert",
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
                    _NAME_KEY: "Integrity",
                    _DESCRIPTION_KEY: "Hash the message and generate secure random bytes",
                    "steps": [
                        {
                            _ID_KEY: "hash",
                            "label": "Hash the message",
                            "command": "security hash",
                            "values": {"value": "{{inputs.message}}", "algorithm": "sha256"},
                            "condition": "{{steps.cert.ok}} == true",
                        },
                        {
                            _ID_KEY: "random",
                            "label": "Generate random bytes",
                            "command": "crypto random",
                            "values": {"num_bytes": 32, "encoding": "hex"},
                            "artifacts": [
                                {_NAME_KEY: "random-hex.txt", "content": "{{steps.random.stdout}}"},
                            ],
                        },
                    ],
                },
            ],
        },
    },
    {
        _ID_KEY: "crypto-audit",
        _NAME_KEY: "Crypto policy audit",
        _DESCRIPTION_KEY: "Inspect a certificate, audit TLS and check SSH banner for a host",
        "document": {
            "version": 1,
            _NAME_KEY: "Crypto policy audit",
            _DESCRIPTION_KEY: "TLS policy, SSH banner and random material checks",
            "stop_on_error": False,
            "timeout": 45.0,
            "inputs": {"host": "example.com", "port": 443},
            "variables": {"source": "template:crypto-audit"},
            "stages": [
                {
                    _NAME_KEY: "TLS",
                    _DESCRIPTION_KEY: "Audit TLS negotiation and certificate policy",
                    "steps": [
                        {
                            _ID_KEY: "tls",
                            "label": "TLS audit",
                            "command": "crypto tls-audit",
                            "values": {"host": "{{inputs.host}}", "port": 443},
                        },
                    ],
                },
                {
                    _NAME_KEY: "SSH",
                    _DESCRIPTION_KEY: "Probe the SSH banner",
                    "steps": [
                        {
                            _ID_KEY: "ssh",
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
            _ID_KEY: template[_ID_KEY],
            _NAME_KEY: template[_NAME_KEY],
            _DESCRIPTION_KEY: template[_DESCRIPTION_KEY],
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
    template = next((item for item in PIPELINE_TEMPLATES if item[_ID_KEY] == template_id), None)
    if template is None:
        raise ValueError(f"Unknown pipeline template: {template_id}")
    document: dict[str, Any] = copy.deepcopy(template["document"])
    if name is not None:
        if not isinstance(name, str):
            raise TypeError("template name must be a string")
        cleaned = name.strip()
        if cleaned:
            document[_NAME_KEY] = cleaned
    return document
