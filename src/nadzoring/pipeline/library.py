"""Built-in portable pipeline templates for dashboard and CLI use."""

from __future__ import annotations

import copy
from typing import Any

PIPELINE_TEMPLATES: tuple[dict[str, Any], ...] = (
    {
        "id": "dns-audit",
        "name": "DNS audit",
        "description": "IDN normalization, DNS health check and TLS certificate verification.",
        "tags": ("dns", "tls"),
        "document": {
            "version": 1,
            "name": "DNS audit",
            "description": "Check DNS health and TLS certificate status for one domain.",
            "stop_on_error": False,
            "timeout": 120.0,
            "inputs": {"domain": "example.com"},
            "variables": {"profile": "standard"},
            "stages": [
                {
                    "name": "Resolve",
                    "description": "Validate the domain and inspect DNS records",
                    "steps": [
                        {
                            "id": "idn",
                            "label": "Normalize IDN",
                            "command": "dns idn",
                            "values": {"names": ["{{inputs.domain}}"]},
                            "artifacts": [
                                {
                                    "name": "idn-summary.json",
                                    "content": {"domain": "{{inputs.domain}}", "result": "{{steps.idn.data}}"},
                                },
                            ],
                        },
                        {
                            "id": "health",
                            "label": "DNS health",
                            "command": "dns health",
                            "values": {"domain": "{{inputs.domain}}"},
                            "condition": "{{steps.idn.ok}} == true",
                        },
                    ],
                },
                {
                    "name": "Verify",
                    "description": "Inspect TLS when DNS health passed",
                    "steps": [
                        {
                            "id": "tls",
                            "label": "TLS certificate",
                            "command": "security check-ssl",
                            "values": {"domains": ["{{inputs.domain}}"]},
                            "condition": "{{steps.health.ok}} == true",
                        },
                    ],
                },
            ],
        },
    },
    {
        "id": "web-health",
        "name": "Web health",
        "description": "HTTP status, HSTS policy and HTTP latency probe for a URL.",
        "tags": ("http", "monitoring"),
        "document": {
            "version": 1,
            "name": "Web health",
            "description": "Probe HTTP availability, HSTS and latency for a URL.",
            "stop_on_error": False,
            "timeout": 90.0,
            "inputs": {"url": "https://example.com"},
            "variables": {},
            "stages": [
                {
                    "name": "HTTP",
                    "description": "Status and HSTS checks",
                    "steps": [
                        {
                            "id": "status",
                            "label": "HTTP status",
                            "command": "http status",
                            "values": {"urls": ["{{inputs.url}}"]},
                        },
                        {
                            "id": "hsts",
                            "label": "HSTS headers",
                            "command": "security check-hsts",
                            "values": {"urls": ["{{inputs.url}}"]},
                            "condition": "{{steps.status.ok}} == true",
                        },
                    ],
                },
                {
                    "name": "Latency",
                    "description": "HTTP ping sample",
                    "steps": [
                        {
                            "id": "ping",
                            "label": "HTTP ping",
                            "command": "network-base http-ping",
                            "values": {"urls": ["{{inputs.url}}"], "timeout": 10},
                        },
                    ],
                },
            ],
        },
    },
    {
        "id": "network-recon",
        "name": "Network recon",
        "description": "Reachability and fast TCP port scan for one host.",
        "tags": ("network", "recon"),
        "document": {
            "version": 1,
            "name": "Network recon",
            "description": "Ping a host and run a fast TCP port scan.",
            "stop_on_error": False,
            "timeout": 180.0,
            "inputs": {"host": "example.com"},
            "variables": {},
            "stages": [
                {
                    "name": "Discovery",
                    "description": "Reachability and port scan",
                    "steps": [
                        {
                            "id": "ping",
                            "label": "Ping host",
                            "command": "network-base ping",
                            "values": {"addresses": ["{{inputs.host}}"], "timeout": 10},
                        },
                        {
                            "id": "ports",
                            "label": "Port scan",
                            "command": "network-base port-scan",
                            "values": {"targets": ["{{inputs.host}}"], "mode": "fast", "ports": "80,443,8080"},
                        },
                    ],
                },
            ],
        },
    },
    {
        "id": "matrix-endpoints",
        "name": "Matrix endpoint checks",
        "description": "Run HTTP status checks across a matrix of target URLs.",
        "tags": ("matrix", "http"),
        "document": {
            "version": 1,
            "name": "Matrix endpoint checks",
            "description": "Check a matrix of URLs concurrently across matrix combinations.",
            "stop_on_error": False,
            "timeout": 60.0,
            "inputs": {},
            "variables": {},
            "stages": [
                {
                    "name": "Matrix",
                    "description": "HTTP checks over target matrix",
                    "steps": [
                        {
                            "id": "status",
                            "label": "HTTP status",
                            "command": "http status",
                            "matrix": {"target": ["https://example.com", "https://example.org"]},
                            "values": {"urls": ["{{matrix.target}}"]},
                            "artifacts": [
                                {
                                    "name": "status.json",
                                    "content": {"target": "{{matrix.target}}"},
                                },
                            ],
                        },
                    ],
                },
            ],
        },
    },
    {
        "id": "external-tool-check",
        "name": "External tool check",
        "description": "Verify availability of a configured thirdparty program.",
        "tags": ("thirdparty",),
        "document": {
            "version": 1,
            "name": "External tool check",
            "description": "Check whether a configured external program is available.",
            "stop_on_error": True,
            "timeout": 30.0,
            "inputs": {"tool": "nmap"},
            "variables": {},
            "stages": [
                {
                    "name": "Tools",
                    "description": "Thirdparty availability",
                    "steps": [
                        {
                            "id": "check",
                            "label": "Check external tool",
                            "command": "thirdparty check",
                            "values": {"tool_name": "{{inputs.tool}}"},
                        },
                    ],
                },
            ],
        },
    },
)


def template_summaries() -> list[dict[str, Any]]:
    """Return lightweight metadata for all built-in templates."""
    return [
        {
            "id": template["id"],
            "name": template["name"],
            "description": template["description"],
            "tags": list(template["tags"]),
        }
        for template in PIPELINE_TEMPLATES
    ]


def template_ids() -> tuple[str, ...]:
    """Return built-in template identifiers."""
    return tuple(str(template["id"]) for template in PIPELINE_TEMPLATES)


def template_document(template_id: str, *, name: str | None = None) -> dict[str, Any]:
    """Return a deep copy of a template document, optionally renamed."""
    template = next((item for item in PIPELINE_TEMPLATES if item["id"] == template_id), None)
    if template is None:
        raise ValueError(f"Unknown pipeline template: {template_id}")
    document = copy.deepcopy(template["document"])
    if name:
        document["name"] = name
    return document
