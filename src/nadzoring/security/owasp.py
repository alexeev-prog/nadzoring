"""OWASP Top 10:2025 and OWASP GenAI/Agentic 2026 self-audit.

The module combines static evidence from the package source tree with runtime
dashboard state (authentication, encryption-at-rest preferences, cookie flags
and strict cryptographic mode).  Reports cover the latest published web Top 10
(2025; the 2026 audit cycle alias is provided), the OWASP GenAI LLM Top 10
2026 and the OWASP Top 10 for Agentic Applications 2026.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path
from typing import Any

OWASP_VERSION: str = "2026"
OWASP_WEB_VERSION: str = "2025"
OWASP_GENAI_VERSION: str = "2026"
OWASP_SOURCE_ROOT: Path = Path(__file__).resolve().parents[1]
MINIMUM_SAFE_VERSIONS: dict[str, tuple[int, int, int]] = {
    "aiohttp": (3, 13, 3),
    "cryptography": (46, 0, 5),
    "requests": (2, 32, 5),
}
_VECTOR_STORE_TOKENS: tuple[str, ...] = (
    "faiss",
    "chromadb",
    "pinecone",
    "weaviate",
    "qdrant",
)

_CATEGORY_SEVERITY: dict[str, str] = {
    "A01:2025": "critical",
    "A02:2025": "high",
    "A03:2025": "critical",
    "A04:2025": "critical",
    "A05:2025": "critical",
    "A06:2025": "high",
    "A07:2025": "critical",
    "A08:2025": "high",
    "A09:2025": "medium",
    "A10:2025": "high",
    "LLM01:2026": "critical",
    "LLM02:2026": "critical",
    "LLM03:2026": "high",
    "LLM04:2026": "high",
    "LLM05:2026": "high",
    "LLM06:2026": "medium",
    "LLM07:2026": "medium",
    "LLM08:2026": "high",
    "LLM09:2026": "medium",
    "LLM10:2026": "critical",
    "ASI01:2026": "critical",
    "ASI02:2026": "critical",
    "ASI03:2026": "critical",
    "ASI04:2026": "high",
    "ASI05:2026": "critical",
    "ASI06:2026": "high",
    "ASI07:2026": "high",
    "ASI08:2026": "high",
    "ASI09:2026": "high",
    "ASI10:2026": "critical",
}
_SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low")

OWASP_TOP10_2021: tuple[dict[str, str], ...] = (
    {
        "id": "A01:2021",
        "name": "Broken Access Control",
        "summary": "Enforce least privilege, deny-by-default authorization and CSRF protection on every route.",
    },
    {
        "id": "A02:2021",
        "name": "Cryptographic Failures",
        "summary": "Protect passwords and stored data with strong cryptography, secure keys and modern TLS.",
    },
    {
        "id": "A03:2021",
        "name": "Injection",
        "summary": "Validate and encode untrusted input and never pass user data through a shell.",
    },
    {
        "id": "A04:2021",
        "name": "Insecure Design",
        "summary": "Apply threat modelling, bounded request limits, timeouts and login abuse throttling.",
    },
    {
        "id": "A05:2021",
        "name": "Security Misconfiguration",
        "summary": "Harden headers, cookies and cache policy and disable unnecessary features by default.",
    },
    {
        "id": "A06:2021",
        "name": "Vulnerable and Outdated Components",
        "summary": "Track runtime dependency versions and keep them above supported security floors.",
    },
    {
        "id": "A07:2021",
        "name": "Identification and Authentication Failures",
        "summary": "Use salted password hashing, optional TOTP, secure sessions and brute-force protection.",
    },
    {
        "id": "A08:2021",
        "name": "Software and Data Integrity Failures",
        "summary": "Write state atomically, validate backups and authenticate encrypted payloads.",
    },
    {
        "id": "A09:2021",
        "name": "Security Logging and Monitoring Failures",
        "summary": "Record auditable events with secret redaction and provide alerting hooks.",
    },
    {
        "id": "A10:2021",
        "name": "Server-Side Request Forgery (SSRF)",
        "summary": "Constrain server-side outbound requests and require authentication before network tooling.",
    },
)

OWASP_TOP10_2025: tuple[dict[str, str], ...] = (
    {
        "id": "A01:2025",
        "name": "Broken Access Control",
        "summary": "Enforce least privilege, deny-by-default authorization and CSRF protection on every route.",
    },
    {
        "id": "A02:2025",
        "name": "Security Misconfiguration",
        "summary": "Harden headers, cookies, cache policy and default feature exposure.",
    },
    {
        "id": "A03:2025",
        "name": "Software Supply Chain Failures",
        "summary": "Lock dependencies, enforce security floors and validate imported artifacts and manifests.",
    },
    {
        "id": "A04:2025",
        "name": "Cryptographic Failures",
        "summary": "Protect passwords and stored data with strong cryptography, secure keys and modern TLS.",
    },
    {
        "id": "A05:2025",
        "name": "Injection",
        "summary": "Validate and encode untrusted input and never pass user data through a shell.",
    },
    {
        "id": "A06:2025",
        "name": "Insecure Design",
        "summary": "Apply threat modelling, bounded request limits, timeouts and login abuse throttling.",
    },
    {
        "id": "A07:2025",
        "name": "Authentication Failures",
        "summary": "Use salted password hashing, optional TOTP, secure sessions and brute-force protection.",
    },
    {
        "id": "A08:2025",
        "name": "Software or Data Integrity Failures",
        "summary": "Write state atomically, validate backups and authenticate encrypted payloads.",
    },
    {
        "id": "A09:2025",
        "name": "Security Logging and Alerting Failures",
        "summary": "Record auditable events with secret redaction and provide alerting hooks.",
    },
    {
        "id": "A10:2025",
        "name": "Mishandling of Exceptional Conditions",
        "summary": "Fail closed on malformed input, storage errors and unexpected exceptions without leaking details.",
    },
)

# OWASP's latest published web edition remains Top 10:2025 as of 2026-12; this
# alias makes the 2026 audit cycle explicit for callers and docs.
OWASP_TOP10_2026: tuple[dict[str, str], ...] = OWASP_TOP10_2025

OWASP_LLM_TOP10_2026: tuple[dict[str, str], ...] = (
    {
        "id": "LLM01:2026",
        "name": "Prompt Injection",
        "summary": "Treat input as data, constrain tool calls and keep model output out of command execution.",
    },
    {
        "id": "LLM02:2026",
        "name": "Sensitive Information Disclosure",
        "summary": "Redact secrets, hash tokens, encrypt stored data and minimise context exposed to models.",
    },
    {
        "id": "LLM03:2026",
        "name": "Excessive Agency",
        "summary": "Bound permissions, require authentication and restrict actions to validated catalog operations.",
    },
    {
        "id": "LLM04:2026",
        "name": "Supply Chain",
        "summary": "Track model, dataset and dependency provenance with locked and pinned versions.",
    },
    {
        "id": "LLM05:2026",
        "name": "Data and Model Poisoning",
        "summary": "Validate data imports, pipeline definitions and backups before they influence behavior.",
    },
    {
        "id": "LLM06:2026",
        "name": "Unbounded Consumption",
        "summary": "Bound request size, JSON complexity, output size, concurrency and execution time.",
    },
    {
        "id": "LLM07:2026",
        "name": "Misinformation",
        "summary": "Prefer structured, validated outputs and sandbox rendered reports instead of unverified free text.",
    },
    {
        "id": "LLM08:2026",
        "name": "Hidden Context Exposure",
        "summary": "Keep logs, tokens, files and encryption keys out of untrusted model context.",
    },
    {
        "id": "LLM09:2026",
        "name": "Vector and Embedding Weaknesses",
        "summary": "Control vector stores and verify tenant isolation and ingestion sources before RAG adoption.",
    },
    {
        "id": "LLM10:2026",
        "name": "Improper Output Handling",
        "summary": "Escape and validate output across HTML, reports and downstream tools with sandboxed rendering.",
    },
)

OWASP_AGENTIC_TOP10_2026: tuple[dict[str, str], ...] = (
    {
        "id": "ASI01:2026",
        "name": "Agent Goal Hijack",
        "summary": "Keep autonomous goals subordinate to authenticated user intent and catalog-bound actions.",
    },
    {
        "id": "ASI02:2026",
        "name": "Tool Misuse and Exploitation",
        "summary": "Apply allow/block argument policies, timeouts and explicit confirmations to tool execution.",
    },
    {
        "id": "ASI03:2026",
        "name": "Identity and Privilege Abuse",
        "summary": "Enforce role-based permissions, CSRF protection and least-privilege token scopes.",
    },
    {
        "id": "ASI04:2026",
        "name": "Agentic Supply Chain Vulnerabilities",
        "summary": "Lock dependencies and validate tools, pipelines and backup artifacts before use.",
    },
    {
        "id": "ASI05:2026",
        "name": "Unexpected Code Execution (RCE)",
        "summary": "Avoid shell execution, use safe parsers and validate every argument passed to tools.",
    },
    {
        "id": "ASI06:2026",
        "name": "Memory & Context Poisoning",
        "summary": "Write state atomically, validate backups and normalise pipeline definitions before persistence.",
    },
    {
        "id": "ASI07:2026",
        "name": "Insecure Inter-Agent Communication",
        "summary": "Protect service endpoints with hardened headers, same-origin checks and modern TLS.",
    },
    {
        "id": "ASI08:2026",
        "name": "Cascading Failures",
        "summary": "Bound concurrency, request size and execution timeouts to contain failures.",
    },
    {
        "id": "ASI09:2026",
        "name": "Human-Agent Trust Exploitation",
        "summary": "Require confirmation for destructive actions and keep users informed about automated changes.",
    },
    {
        "id": "ASI10:2026",
        "name": "Rogue Agents",
        "summary": "Expire sessions and tokens, clear state on logout and record auditable activity events.",
    },
)


@dataclass(frozen=True)
class OwaspRuntimeContext:
    """Runtime dashboard state used for OWASP controls that depend on configuration.

    Attributes:
        auth_required: Authentication store exists and access is protected.
        totp_enabled: TOTP is enabled for the configured login.
        cookie_secure: Session cookies use the Secure attribute (HTTPS).
        crypto_mode: Strict cryptographic response headers are enabled.
        encrypt_pipelines: Pipelines, versions, runs and artifacts are encrypted.
        encrypt_results: Command results are encrypted at rest.
    """

    auth_required: bool = False
    totp_enabled: bool = False
    cookie_secure: bool = False
    crypto_mode: bool = False
    encrypt_pipelines: bool = False
    encrypt_results: bool = False


def _check(
    category: str,
    control_id: str,
    title: str,
    status: str,
    detail: str,
    recommendation: str,
    *,
    scope: str = "project",
) -> dict[str, Any]:
    """Build one normalised OWASP control result."""
    return {
        "category": category,
        "id": control_id,
        "title": title,
        "status": status,
        "severity": _CATEGORY_SEVERITY.get(category, "medium"),
        "detail": detail,
        "recommendation": recommendation,
        "scope": scope,
    }


def _source_text(root: Path, relative: str) -> str:
    """Read a source file, returning an empty string when unavailable."""
    try:
        return (root / relative).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""


def _source_control(
    root: Path,
    relative: str,
    *,
    category: str,
    control_id: str,
    title: str,
    needles: tuple[str, ...],
    detail: str,
    recommendation: str,
    forbidden: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Evaluate a static control by checking implementation markers in a file."""
    text = _source_text(root, relative)
    passed = all(needle in text for needle in needles) and not any(term in text for term in forbidden)
    outcome = detail if passed else f"Expected implementation markers were not found in {relative}."
    return _check(
        category,
        control_id,
        title,
        "pass" if passed else "fail",
        outcome,
        recommendation,
    )


def _numeric_version(value: str) -> tuple[int, ...]:
    """Convert a dotted version string to a comparable numeric tuple."""
    numbers: list[int] = []
    for part in value.split(".")[:3]:
        prefix = ""
        for character in part:
            if not character.isdigit():
                break
            prefix += character
        numbers.append(int(prefix) if prefix else 0)
    return tuple(numbers)


def _find_ancestor_file(root: Path, name: str) -> Path | None:
    """Find a file in ``root`` or one of its parent directories."""
    for directory in (root, *root.parents):
        candidate = directory / name
        if candidate.is_file():
            return candidate
    return None


def _dependency_control(
    category: str = "A03:2025",
    control_id: str = "a03_dependency_floors",
) -> dict[str, Any]:
    """Check installed runtime dependency versions against safe floors."""
    installed: list[str] = []
    issues: list[str] = []
    for package, minimum in MINIMUM_SAFE_VERSIONS.items():
        try:
            version = metadata.version(package)
        except metadata.PackageNotFoundError:
            issues.append(f"{package} is not installed")
            continue
        minimum_text = ".".join(str(part) for part in minimum)
        if _numeric_version(version) < minimum:
            issues.append(f"{package} {version} is below {minimum_text}")
        else:
            installed.append(f"{package} {version}")
    if issues:
        return _check(
            category,
            control_id,
            "Runtime dependency security floors",
            "fail",
            "; ".join(issues),
            "Upgrade dependencies to the supported security floors and run a dependency scan in CI.",
        )
    return _check(
        category,
        control_id,
        "Runtime dependency security floors",
        "pass",
        f"Installed versions meet minimum floors: {', '.join(installed)}.",
        "Keep running uv lock --check and a dependency vulnerability scanner in CI.",
    )


def _lockfile_control(
    root: Path,
    category: str = "A03:2025",
    control_id: str = "a03_supply_chain_lockfile",
) -> dict[str, Any]:
    """Verify that a dependency lockfile accompanies the source tree."""
    lockfile = _find_ancestor_file(root, "uv.lock")
    if lockfile is None:
        return _check(
            category,
            control_id,
            "Dependency lockfile present",
            "fail",
            "No uv.lock found next to the package source or its parent directories.",
            "Commit uv.lock and install with locked dependencies in CI and releases.",
        )
    return _check(
        category,
        control_id,
        "Dependency lockfile present",
        "pass",
        "A uv.lock dependency lockfile is present for reproducible builds.",
        "Keep uv.lock updated and review dependency changes before release.",
    )


def _package_shell_free_control(
    root: Path,
    category: str = "A05:2025",
    control_id: str = "a05_package_shell_free",
) -> dict[str, Any]:
    """Fail when any package source file uses shell=True."""
    violations: list[str] = []
    for path in sorted(root.rglob("*.py")):
        if path == root / "security" / "owasp.py":
            continue
        text = _source_text(root, path.relative_to(root).as_posix())
        if "shell=True" in text or "shell = True" in text:
            violations.append(path.relative_to(root).as_posix())
    if violations:
        return _check(
            category,
            control_id,
            "Shell-free subprocess usage",
            "fail",
            f"shell=True found in: {', '.join(violations)}",
            "Replace shell=True with an argument list passed directly to subprocess.",
        )
    return _check(
        category,
        control_id,
        "Shell-free subprocess usage",
        "pass",
        "Package sources do not use shell=True for subprocess execution.",
        "Keep subprocess calls shell-free and validate user-controlled arguments.",
    )


def _vector_store_control(root: Path) -> dict[str, Any]:
    """Audit whether unmanaged vector-store dependencies are present."""
    manifest = _find_ancestor_file(root, "pyproject.toml")
    text = manifest.read_text(encoding="utf-8").lower() if manifest is not None else ""
    found = [token for token in _VECTOR_STORE_TOKENS if token in text]
    if found:
        return _check(
            "LLM09:2026",
            "llm09_vector_store_review",
            "Vector store governance",
            "warn",
            f"Vector store dependencies detected: {', '.join(found)}; verify tenant isolation and ingestion controls.",
            "Require source validation, per-tenant namespaces and access control for any vector store.",
        )
    return _check(
        "LLM09:2026",
        "llm09_vector_store_review",
        "Vector store governance",
        "pass",
        "No unmanaged vector database dependency is present in pyproject.toml.",
        "Before adding RAG, validate sources, tenant isolation and embedding access controls.",
    )


def _web_project_checks(root: Path) -> list[dict[str, Any]]:
    """Evaluate static OWASP Top 10:2025 controls against the source tree."""
    return [
        _source_control(
            root,
            "web/server.py",
            category="A01:2025",
            control_id="a01_access_control",
            title="Deny-by-default auth and CSRF",
            needles=("auth_middleware", "role_allows", "X-CSRF-Token", "hmac.compare_digest"),
            detail="Auth middleware enforces session/API-token roles and CSRF tokens on unsafe requests.",
            recommendation="Keep authorization and CSRF checks in the shared middleware for new routes.",
        ),
        _source_control(
            root,
            "commands/web_commands.py",
            category="A01:2025",
            control_id="a01_loopback_default",
            title="Loopback bind guard",
            needles=("_is_loopback", "--allow-remote"),
            detail="The web server binds loopback by default and requires explicit flags for remote exposure.",
            recommendation="Keep remote binding behind authentication and explicit opt-in flags.",
        ),
        _source_control(
            root,
            "web/server.py",
            category="A02:2025",
            control_id="a02_security_headers",
            title="Hardened HTTP response headers",
            needles=(
                "Content-Security-Policy",
                "X-Content-Type-Options",
                "X-Frame-Options",
                "Referrer-Policy",
                "Permissions-Policy",
                "Cross-Origin-Opener-Policy",
            ),
            detail="Security middleware adds CSP, framing, MIME, referrer, permissions and COOP/CORP headers.",
            recommendation="Keep the shared middleware ahead of all routes and review CSP on new assets.",
        ),
        _source_control(
            root,
            "web/server.py",
            category="A02:2025",
            control_id="a02_no_store",
            title="No-store API caching",
            needles=("Cache-Control", "no-store"),
            detail="Dashboard HTML and API responses are marked no-store; strict mode also adds COEP.",
            recommendation="Avoid caching authenticated responses in proxies or CDNs.",
        ),
        _source_control(
            root,
            "web/server.py",
            category="A02:2025",
            control_id="a02_cookie_flags",
            title="Hardened session cookie attributes",
            needles=("httponly=True", 'samesite="Strict"', "secure=self.settings.cookie_secure"),
            detail="Session cookies are HttpOnly, SameSite=Strict and support the Secure attribute behind HTTPS.",
            recommendation="Enable --cookie-secure whenever the dashboard is served over HTTPS.",
        ),
        _dependency_control(),
        _lockfile_control(root),
        _source_control(
            root,
            "security/at_rest.py",
            category="A04:2025",
            control_id="a04_encrypted_envelopes",
            title="Authenticated AES-256-GCM envelopes",
            needles=("AESGCM", "InvalidTag", "storage_key_path"),
            detail="Stored JSON documents use AES-256-GCM with purpose-bound AAD and authenticated failure handling.",
            recommendation="Never log or commit storage.key; back it up separately from encrypted state.",
        ),
        _source_control(
            root,
            "web/auth.py",
            category="A04:2025",
            control_id="a04_password_hashing",
            title="Salted scrypt password hashing",
            needles=("hashlib.scrypt", '_SCHEME: str = "scrypt"'),
            detail="Dashboard credentials are stored as salted scrypt hashes with bounded parameters.",
            recommendation="Keep password hashing parameters aligned with current OWASP guidance.",
        ),
        _source_control(
            root,
            "security/crypto.py",
            category="A04:2025",
            control_id="a04_tls_floor",
            title="Modern TLS floor",
            needles=("TLSVersion.TLSv1_2", "TLSVersion.TLSv1_3"),
            detail="TLS auditing enforces TLS 1.2 or 1.3 as the minimum protocol version.",
            recommendation="Ensure remote deployments terminate TLS 1.2+ only.",
        ),
        _source_control(
            root,
            "pipeline/files.py",
            category="A05:2025",
            control_id="a05_safe_yaml",
            title="Safe YAML pipeline parsing",
            needles=("safe_load", "def parse_pipeline_text"),
            forbidden=("yaml.load(", "yaml.unsafe_load("),
            detail="Pipeline YAML is parsed with yaml.safe_load rather than arbitrary object constructors.",
            recommendation="Never replace safe_load with a loader capable of executing Python objects.",
        ),
        _source_control(
            root,
            "pipeline/conditions.py",
            category="A05:2025",
            control_id="a05_safe_conditions",
            title="Safe condition literal evaluation",
            needles=("ast.literal_eval",),
            detail="Pipeline conditions evaluate literals with ast.literal_eval and a dedicated parser.",
            recommendation="Do not introduce Python eval/exec for condition or template expressions.",
        ),
        _source_control(
            root,
            "web/runner.py",
            category="A05:2025",
            control_id="a05_shell_free",
            title="Shell-free subprocess execution",
            needles=("create_subprocess_exec", "validate_values"),
            forbidden=("shell=True",),
            detail="Catalog commands execute via create_subprocess_exec with typed argument validation and no shell.",
            recommendation="Never introduce shell=True or unsanitised argument interpolation.",
        ),
        _package_shell_free_control(root),
        _source_control(
            root,
            "web/server.py",
            category="A05:2025",
            control_id="a05_json_validation",
            title="Bounded JSON request parsing",
            needles=("_validate_json_limits", "math.isfinite"),
            detail="Request parsing enforces JSON depth/node limits and rejects non-finite numbers.",
            recommendation="Keep body limits and finite-number checks on every JSON endpoint.",
        ),
        _source_control(
            root,
            "web/static/core.js",
            category="A05:2025",
            control_id="a05_output_escaping",
            title="Context-aware HTML escaping",
            needles=("function esc", 'replaceAll("&", "&amp;")', 'replaceAll("<", "&lt;")'),
            detail="The SPA escapes dynamic values before interpolating them into HTML templates.",
            recommendation="Continue routing rendered values through esc() and avoid raw HTML injection.",
        ),
        _source_control(
            root,
            "web/runner.py",
            category="A06:2025",
            control_id="a06_timeout_bounds",
            title="Bounded command timeouts",
            needles=("_MIN_TIMEOUT", "_MAX_TIMEOUT"),
            detail="Web command execution clamps timeouts to the configured minimum and maximum.",
            recommendation="Review timeout ceilings whenever new long-running commands are added.",
        ),
        _source_control(
            root,
            "web/server.py",
            category="A06:2025",
            control_id="a06_request_limits",
            title="Request size and depth limits",
            needles=("_MAX_BODY", "client_max_size", "_MAX_JSON_DEPTH"),
            detail="The aiohttp app bounds request bodies and JSON structure before handlers run.",
            recommendation="Retain explicit limits for any new upload or import endpoint.",
        ),
        _source_control(
            root,
            "web/server.py",
            category="A06:2025",
            control_id="a06_login_throttle",
            title="Login brute-force throttling",
            needles=("_LOGIN_MAX_FAILURES", "_LOGIN_WINDOW_SECONDS", "_too_many_failures"),
            detail="Failed logins are rate-limited per client address with a bounded sliding window.",
            recommendation="Pair application throttling with proxy-level rate limiting for remote exposure.",
        ),
        _source_control(
            root,
            "web/auth.py",
            category="A07:2025",
            control_id="a07_totp",
            title="Password and TOTP verification",
            needles=("hashlib.scrypt", "verify_totp", "hmac.compare_digest"),
            detail="Authentication verifies scrypt password hashes and RFC 6238 TOTP codes in constant time.",
            recommendation="Require TOTP for remote deployments and rotate credentials after exposure.",
        ),
        _source_control(
            root,
            "web/server.py",
            category="A07:2025",
            control_id="a07_sessions",
            title="Random server-side sessions",
            needles=("_session_from_request", "secrets.token_urlsafe", "_set_session_cookie"),
            detail="Sessions use random server-side tokens with bounded lifetime and hardened cookie attributes.",
            recommendation="Set an appropriate session TTL for your deployment.",
        ),
        _source_control(
            root,
            "web/tokens.py",
            category="A07:2025",
            control_id="a07_token_lifecycle",
            title="Hashed, scoped and expiring API tokens",
            needles=("sha256", "expires_at", "def role_allows"),
            detail="API tokens store SHA-256 hashes, support expiry and enforce role checks.",
            recommendation="Keep token lifetimes short and revoke unused tokens.",
        ),
        _source_control(
            root,
            "utils/storage.py",
            category="A08:2025",
            control_id="a08_atomic_writes",
            title="Atomic state persistence",
            needles=("os.fsync", "_write_temporary", "temporary.replace"),
            detail="State files are written to a temporary file, fsynced and atomically replaced.",
            recommendation="Use atomic_write_text/atomic_write_json for all persistent dashboard state.",
        ),
        _source_control(
            root,
            "web/backup.py",
            category="A08:2025",
            control_id="a08_backup_validation",
            title="Validated backup restore",
            needles=("def validate_backup", "def persist_backup"),
            detail="Backup imports validate the full bundle before atomically replacing live state.",
            recommendation="Keep backup validation exhaustive for every new persisted store.",
        ),
        _source_control(
            root,
            "pipeline/schema.py",
            category="A08:2025",
            control_id="a08_pipeline_validation",
            title="Pipeline document normalisation",
            needles=("def normalise_pipeline",),
            detail="Pipeline definitions are normalised and bounded before storage or execution.",
            recommendation="Validate imported YAML/JSON pipelines through the schema before running them.",
        ),
        _source_control(
            root,
            "security/at_rest.py",
            category="A08:2025",
            control_id="a08_authenticated_encryption",
            title="Authenticated encrypted storage",
            needles=("AESGCM", "InvalidTag"),
            detail="Encrypted storage envelopes use authenticated AES-256-GCM and reject tampered ciphertext.",
            recommendation="Never replace authenticated encryption with unauthenticated modes.",
        ),
        _source_control(
            root,
            "web/logs.py",
            category="A09:2025",
            control_id="a09_audit_log",
            title="Persistent activity audit log",
            needles=("class EventLog", "def append"),
            detail="Dashboard events are appended to a persistent JSONL audit log with bounded reads.",
            recommendation="Monitor the activity log and protect its directory permissions.",
        ),
        _source_control(
            root,
            "web/logs.py",
            category="A09:2025",
            control_id="a09_secret_redaction",
            title="Secret redaction in logs",
            needles=("_SENSITIVE_KEYS", "def redact", "[redacted]"),
            detail="Sensitive keys such as passwords, tokens and private keys are redacted before logging.",
            recommendation="Add new secret field names to the redaction set when introducing features.",
        ),
        _source_control(
            root,
            "web/alerts.py",
            category="A09:2025",
            control_id="a09_alerting",
            title="Alert evaluation hooks",
            needles=("def evaluate_pipeline_alerts", "def evaluate_monitoring_alerts"),
            detail="Pipeline and monitoring failures feed alert rules with bounded cooldowns and history.",
            recommendation="Configure notification destinations and review triggered alerts.",
        ),
        _source_control(
            root,
            "web/notifications.py",
            category="A09:2025",
            control_id="a09_notifications",
            title="Event notification delivery",
            needles=("async def notify_event", "https://api.telegram.org"),
            detail="Subscribed security events can be delivered through the fixed Telegram Bot API endpoint.",
            recommendation="Treat the bot token as a secret and keep notification subscriptions minimal.",
        ),
        _source_control(
            root,
            "web/results.py",
            category="A04:2025",
            control_id="a04_command_results_encryption",
            title="Encrypted command result store",
            needles=("save_result", "load_results", "write_storage_json", "command-results"),
            detail="Saved command results are AES-256-GCM encrypted at rest with a purpose-bound AAD label.",
            recommendation="Keep command result encryption enabled and back up storage.key separately.",
        ),
        _source_control(
            root,
            "web/server.py",
            category="A05:2025",
            control_id="a05_path_safety",
            title="Safe filename and artifact path handling",
            needles=("_safe_filename_part", "artifacts"),
            detail="User-controlled names are sanitised before use in filenames and artifact paths.",
            recommendation="Keep path components validated and reject traversal on new download routes.",
        ),
        _source_control(
            root,
            "pipeline/store.py",
            category="A05:2025",
            control_id="a05_artifact_path_safety",
            title="Validated artifact identifiers",
            needles=("_safe_run_id", "_safe_artifact_name", "artifact_path"),
            detail="Pipeline run ids and artifact names are validated before resolving filesystem paths.",
            recommendation="Never resolve artifact paths from unvalidated run or file identifiers.",
        ),
        _source_control(
            root,
            "web/results.py",
            category="A08:2025",
            control_id="a08_result_validation",
            title="Validated encrypted result payloads",
            needles=("_validate_result", "MAX_RESULT_BYTES", "allow_nan=False"),
            detail="Stored command results are validated, size-bounded and reject non-finite JSON values.",
            recommendation="Keep validation on every persisted result before encryption and storage.",
        ),
        _source_control(
            root,
            "web/server.py",
            category="A10:2025",
            control_id="a10_error_middleware",
            title="Fail-closed exception handling",
            needles=(
                "error_middleware",
                "StorageEncryptionError",
                "Internal server error",
                "HTTPRequestEntityTooLarge",
            ),
            detail="Middleware maps expected errors to bounded JSON responses and hides internal exception details.",
            recommendation="Keep unexpected exceptions behind a generic 500 response and structured logs.",
        ),
        _source_control(
            root,
            "web/runner.py",
            category="A10:2025",
            control_id="a10_runner_error_fields",
            title="Structured command failure reporting",
            needles=("timed_out", "def _is_failure", "_parse_json"),
            detail="Command failures return structured error fields instead of corrupting partial output.",
            recommendation="Preserve structured error/timeout reporting for new command runners.",
        ),
        _source_control(
            root,
            "web/notifications.py",
            category="A10:2025",
            control_id="a10_fixed_outbound_endpoint",
            title="Fixed outbound notification endpoint",
            needles=("https://api.telegram.org", "quote(bot_token", "disable_web_page_preview"),
            detail="Notification requests target the fixed Telegram Bot API HTTPS endpoint, not user-supplied URLs.",
            recommendation="Do not add arbitrary server-side URL fetching to dashboard endpoints.",
        ),
    ]


def _web_runtime_checks(context: OwaspRuntimeContext) -> list[dict[str, Any]]:
    """Evaluate runtime controls for OWASP Top 10:2025 authentication and crypto."""
    storage_encrypted = context.encrypt_pipelines and context.encrypt_results
    storage_detail = (
        "Pipelines, versions, runs, artifacts and command results are encrypted at rest."
        if storage_encrypted
        else "Encryption at rest is not enabled for both pipelines and command results."
    )
    cookie_detail = (
        "Session cookies are marked Secure; terminate TLS before exposing the dashboard."
        if context.cookie_secure
        else (
            "Local loopback mode: no session cookies until authentication is configured."
            if not context.auth_required
            else "Authentication is enabled but session cookies are not marked Secure."
        )
    )
    cookie_status = "pass" if context.cookie_secure or not context.auth_required else "warn"
    return [
        _check(
            "A01:2025",
            "a01_runtime_auth",
            "Dashboard authentication status",
            "pass" if context.auth_required else "warn",
            (
                "Authentication is required for dashboard and API access."
                if context.auth_required
                else "Local loopback mode: authentication is disabled."
            ),
            "Run nadzoring web auth setup before exposing the dashboard remotely.",
            scope="runtime",
        ),
        _check(
            "A02:2025",
            "a02_runtime_secure_cookies",
            "Secure session cookies",
            cookie_status,
            cookie_detail,
            "Serve the dashboard behind HTTPS with --cookie-secure enabled.",
            scope="runtime",
        ),
        _check(
            "A02:2025",
            "a02_runtime_crypto_mode",
            "Strict cryptographic header mode",
            "pass" if context.crypto_mode else "warn",
            (
                "crypto_mode is active: COEP and strict no-store headers are enforced."
                if context.crypto_mode
                else "crypto_mode is inactive; COEP and strict caching headers are not enabled."
            ),
            "Enable Cryptographic security mode in Cryptography settings.",
            scope="runtime",
        ),
        _check(
            "A04:2025",
            "a04_runtime_storage_encryption",
            "Encryption at rest",
            "pass" if storage_encrypted else "warn",
            storage_detail,
            "Enable Encrypt pipelines and Encrypt command results in Security & storage settings.",
            scope="runtime",
        ),
        _check(
            "A07:2025",
            "a07_runtime_totp",
            "TOTP second factor",
            "pass" if context.totp_enabled else "warn",
            (
                "TOTP is enabled for dashboard authentication."
                if context.totp_enabled
                else "TOTP second factor is not enabled."
            ),
            "Configure the authentication store with TOTP enabled: nadzoring web auth setup.",
            scope="runtime",
        ),
    ]


def _genai_checks(root: Path) -> list[dict[str, Any]]:
    """Evaluate OWASP GenAI LLM Top 10:2026 readiness controls."""
    return [
        _source_control(
            root,
            "web/server.py",
            category="LLM01:2026",
            control_id="llm01_input_validation",
            title="Typed input validation boundary",
            needles=("_validate_json_limits", "math.isfinite"),
            detail="Untrusted request payloads are parsed as bounded JSON and typed values before use.",
            recommendation="Keep model/tool inputs separated from instructions and validate all untrusted values.",
        ),
        _source_control(
            root,
            "pipeline/conditions.py",
            category="LLM01:2026",
            control_id="llm01_safe_expression_eval",
            title="Safe prompt/condition expression evaluation",
            needles=("ast.literal_eval",),
            detail="Condition expressions use a parsed AST/literal evaluator instead of evaluating arbitrary code.",
            recommendation="Never feed raw model output into eval/exec or shell commands.",
        ),
        _source_control(
            root,
            "web/logs.py",
            category="LLM02:2026",
            control_id="llm02_secret_redaction",
            title="Secret redaction before logging",
            needles=("_SENSITIVE_KEYS", "def redact", "[redacted]"),
            detail="Sensitive keys are redacted from audit logs before persistence.",
            recommendation="Redact prompts, credentials and personal data before sending context to models.",
        ),
        _source_control(
            root,
            "web/tokens.py",
            category="LLM02:2026",
            control_id="llm02_token_hashing",
            title="Hashed API token storage",
            needles=("sha256", "expires_at", "def role_allows"),
            detail="API tokens are stored as hashes with expiry and scoped roles instead of plaintext secrets.",
            recommendation="Keep secrets hashed and out of LLM context windows.",
        ),
        _source_control(
            root,
            "web/results.py",
            category="LLM02:2026",
            control_id="llm02_result_store_encryption",
            title="Encrypted saved command results",
            needles=("save_result", "write_storage_json", "command-results"),
            detail="Saved command outputs are encrypted with authenticated AES-256-GCM storage envelopes.",
            recommendation="Never persist model/command output with sensitive data unencrypted.",
        ),
        _source_control(
            root,
            "web/runner.py",
            category="LLM03:2026",
            control_id="llm03_catalog_only_actions",
            title="Catalog-bound action execution",
            needles=("catalog_index", "entry = index.get(command_id)", "validate_values"),
            detail="Dashboard actions are restricted to validated catalog commands instead of arbitrary tool calls.",
            recommendation="Require explicit allowlists and approval for any agent-initiated tool action.",
        ),
        _source_control(
            root,
            "web/server.py",
            category="LLM03:2026",
            control_id="llm03_role_checks",
            title="Authentication and scoped roles",
            needles=("auth_middleware", "role_allows", "X-CSRF-Token"),
            detail="Actions require authentication, CSRF tokens and role-scoped API tokens.",
            recommendation="Apply least-privilege scopes and human confirmation to high-impact actions.",
        ),
        _dependency_control(category="LLM04:2026", control_id="llm04_supply_chain_floors"),
        _lockfile_control(root, category="LLM04:2026", control_id="llm04_supply_chain_lockfile"),
        _source_control(
            root,
            "web/backup.py",
            category="LLM05:2026",
            control_id="llm05_backup_validation",
            title="Validated backup/import data",
            needles=("def validate_backup", "def persist_backup"),
            detail="Imported backups are fully validated before replacing state, limiting poisoned data ingestion.",
            recommendation="Validate provenance and integrity of datasets, models and imported state.",
        ),
        _source_control(
            root,
            "pipeline/schema.py",
            category="LLM05:2026",
            control_id="llm05_pipeline_validation",
            title="Normalised pipeline definitions",
            needles=("def normalise_pipeline",),
            detail="Pipeline definitions are normalised and bounded before storage or execution.",
            recommendation="Keep validation rules strict for any external data used in generation or automation.",
        ),
        _source_control(
            root,
            "web/server.py",
            category="LLM06:2026",
            control_id="llm06_request_limits",
            title="Bounded request consumption",
            needles=("_MAX_BODY", "client_max_size", "_MAX_JSON_DEPTH", "_MAX_JSON_NODES"),
            detail="Request size, JSON depth and node count are bounded before handler execution.",
            recommendation="Add token, cost and rate budgets before introducing LLM API calls.",
        ),
        _source_control(
            root,
            "web/runner.py",
            category="LLM06:2026",
            control_id="llm06_execution_bounds",
            title="Bounded execution time and output",
            needles=("_MIN_TIMEOUT", "_MAX_TIMEOUT", "_MAX_OUTPUT"),
            detail="Command execution is limited in time and captured output size.",
            recommendation="Retain strict timeouts and quotas for agent actions and model calls.",
        ),
        _source_control(
            root,
            "web/runner.py",
            category="LLM07:2026",
            control_id="llm07_structured_output",
            title="Structured JSON output parsing",
            needles=("_parse_json", "validate_values"),
            detail="Command outputs are parsed into structured JSON and typed values rather than trusted free text.",
            recommendation="Validate and cite generated claims; never treat unverified text as authoritative.",
        ),
        _source_control(
            root,
            "web/server.py",
            category="LLM07:2026",
            control_id="llm07_sandboxed_output",
            title="Sandboxed report rendering",
            needles=("sandbox; default-src 'none'",),
            detail="Generated HTML reports and artifacts are served with a sandboxing Content-Security-Policy.",
            recommendation="Keep generated content sandboxed and separately validated before display or execution.",
        ),
        _source_control(
            root,
            "web/logs.py",
            category="LLM08:2026",
            control_id="llm08_hidden_context_redaction",
            title="Hidden context redaction",
            needles=("_SENSITIVE_KEYS", "def redact"),
            detail="Sensitive context keys are removed from persisted logs and never exposed through API responses.",
            recommendation="Keep hidden prompts, system instructions and secrets out of model-accessible context.",
        ),
        _source_control(
            root,
            "security/at_rest.py",
            category="LLM08:2026",
            control_id="llm08_encrypted_context",
            title="Encrypted hidden state at rest",
            needles=("AESGCM", "storage_key_path"),
            detail="Stored context and encrypted state use AES-256-GCM and a dedicated 0600 storage key.",
            recommendation="Encrypt any hidden context or embeddings persisted outside memory.",
        ),
        _vector_store_control(root),
        _source_control(
            root,
            "web/static/core.js",
            category="LLM10:2026",
            control_id="llm10_output_escaping",
            title="Escaped model-facing output",
            needles=("function esc", 'replaceAll("&", "&amp;")', 'replaceAll("<", "&lt;")'),
            detail="Dynamic output rendered in dashboard HTML is escaped before interpolation.",
            recommendation="Encode and validate all model output before HTML, shell, SQL or URL sinks.",
        ),
        _source_control(
            root,
            "web/server.py",
            category="LLM10:2026",
            control_id="llm10_sandboxed_reports",
            title="Sandboxed report output",
            needles=("sandbox; default-src 'none'", "_ARTIFACT_CONTENT_TYPES"),
            detail="Reports and artifacts are hardened with sandbox CSP and explicit content-type allowlists.",
            recommendation="Never render untrusted generated output unsandboxed.",
        ),
    ]


def _genai_runtime_checks(context: OwaspRuntimeContext) -> list[dict[str, Any]]:
    """Evaluate runtime controls for GenAI data protection and agency."""
    encrypted = context.encrypt_pipelines and context.encrypt_results
    return [
        _check(
            "LLM02:2026",
            "llm02_runtime_encryption",
            "Encrypted sensitive context",
            "pass" if encrypted else "warn",
            (
                "Pipelines and command results are encrypted at rest."
                if encrypted
                else "Encryption at rest is not enabled for both pipelines and command results."
            ),
            "Enable Encrypt pipelines and Encrypt command results in Security & storage settings.",
            scope="runtime",
        ),
        _check(
            "LLM03:2026",
            "llm03_runtime_auth",
            "Authenticated agency boundary",
            "pass" if context.auth_required else "warn",
            (
                "Authentication is required before actions can be triggered."
                if context.auth_required
                else "Local loopback mode: actions are available without authentication."
            ),
            "Enable dashboard authentication before exposing AI or automation features.",
            scope="runtime",
        ),
    ]


def _agentic_checks(root: Path) -> list[dict[str, Any]]:
    """Evaluate OWASP Top 10 for Agentic Applications 2026 readiness controls."""
    return [
        _source_control(
            root,
            "web/runner.py",
            category="ASI01:2026",
            control_id="asi01_catalog_execution",
            title="Goal-bounded catalog execution",
            needles=("catalog_index", "entry = index.get(command_id)", "create_subprocess_exec"),
            detail="Execution is bound to catalogued commands with validated arguments rather than arbitrary goals.",
            recommendation="Keep autonomous goals subordinate to explicit allowlisted actions and user intent.",
        ),
        _source_control(
            root,
            "commands/web_commands.py",
            category="ASI01:2026",
            control_id="asi01_loopback_guard",
            title="Exposure guard for autonomous actions",
            needles=("_is_loopback", "--allow-remote"),
            detail="Remote exposure requires explicit flags and configured authentication.",
            recommendation="Keep loopback by default and require authentication for remote agent actions.",
        ),
        _source_control(
            root,
            "thirdparty/models.py",
            category="ASI02:2026",
            control_id="asi02_tool_argument_policy",
            title="Tool argument allow/block policies",
            needles=("allowed_args", "blocked_args"),
            detail="External tool definitions support argument allowlists and blocked option prefixes.",
            recommendation="Apply explicit allow/block policies and confirmation to every tool invocation.",
        ),
        _source_control(
            root,
            "web/server.py",
            category="ASI03:2026",
            control_id="asi03_role_policy",
            title="Scoped role policy",
            needles=("role_allows", "auth_middleware", "X-CSRF-Token"),
            detail="Requests enforce session/API-token roles and CSRF protection.",
            recommendation="Keep identity, delegation and privilege boundaries explicit for agent actions.",
        ),
        _source_control(
            root,
            "web/tokens.py",
            category="ASI03:2026",
            control_id="asi03_token_scopes",
            title="Scoped expiring tokens",
            needles=("def role_allows", "expires_at", "TOKEN_ROLES"),
            detail="API tokens are scoped to roles and can expire or be revoked.",
            recommendation="Use short-lived scoped credentials for agents and integrations.",
        ),
        _dependency_control(category="ASI04:2026", control_id="asi04_supply_chain_floors"),
        _lockfile_control(root, category="ASI04:2026", control_id="asi04_supply_chain_lockfile"),
        _package_shell_free_control(root, category="ASI05:2026", control_id="asi05_package_shell_free"),
        _source_control(
            root,
            "pipeline/files.py",
            category="ASI05:2026",
            control_id="asi05_safe_yaml",
            title="Safe YAML parsing for agent pipelines",
            needles=("safe_load",),
            forbidden=("yaml.load(", "yaml.unsafe_load("),
            detail="Pipeline YAML uses safe_load so configuration cannot instantiate arbitrary Python objects.",
            recommendation="Never execute untrusted pipeline or agent code without safe parsing and validation.",
        ),
        _source_control(
            root,
            "pipeline/conditions.py",
            category="ASI05:2026",
            control_id="asi05_safe_conditions",
            title="Safe condition evaluation",
            needles=("ast.literal_eval",),
            detail="Condition expressions avoid Python eval/exec and use a restricted parser.",
            recommendation="Keep all dynamic expressions interpreted by a bounded parser.",
        ),
        _source_control(
            root,
            "utils/storage.py",
            category="ASI06:2026",
            control_id="asi06_atomic_persistence",
            title="Atomic memory/state persistence",
            needles=("os.fsync", "_write_temporary", "temporary.replace"),
            detail="Persisted state is written atomically to prevent partial or poisoned writes.",
            recommendation="Write state atomically and validate its integrity before reuse.",
        ),
        _source_control(
            root,
            "web/backup.py",
            category="ASI06:2026",
            control_id="asi06_backup_validation",
            title="Validated backup imports",
            needles=("def validate_backup", "def persist_backup"),
            detail="Backup import validation rejects malformed or oversized state before replacement.",
            recommendation="Validate all imported memory/context data and keep provenance metadata.",
        ),
        _source_control(
            root,
            "web/server.py",
            category="ASI07:2026",
            control_id="asi07_transport_security",
            title="Hardened service communication",
            needles=("Content-Security-Policy", "Cross-Origin-Opener-Policy", "_same_origin"),
            detail="Dashboard responses enforce CSP/COOP/CORP headers and same-origin checks.",
            recommendation="Authenticate and encrypt all inter-agent message channels.",
        ),
        _source_control(
            root,
            "security/crypto.py",
            category="ASI07:2026",
            control_id="asi07_tls_floor",
            title="Modern TLS baseline",
            needles=("TLSVersion.TLSv1_2", "TLSVersion.TLSv1_3"),
            detail="TLS policy audits enforce TLS 1.2 or 1.3 as the minimum accepted version.",
            recommendation="Require modern TLS and peer verification for inter-service transport.",
        ),
        _source_control(
            root,
            "web/server.py",
            category="ASI08:2026",
            control_id="asi08_concurrency_limits",
            title="Bounded concurrency and payloads",
            needles=("asyncio.Semaphore", "_MAX_BODY", "client_max_size"),
            detail="Dashboard execution bounds concurrency and request size to contain overload",
            recommendation="Add circuit breakers and per-agent budgets for multi-agent workflows.",
        ),
        _source_control(
            root,
            "pipeline/schema.py",
            category="ASI08:2026",
            control_id="asi08_failure_containment",
            title="Stop-on-error and bounded steps",
            needles=("stop_on_error", "MAX_STEPS"),
            detail="Pipeline definitions bound step counts and support fail-fast error containment.",
            recommendation="Use retries with backoff and fail-fast policies to avoid cascading faults.",
        ),
        _source_control(
            root,
            "web/preferences.py",
            category="ASI09:2026",
            control_id="asi09_destructive_confirmation",
            title="Destructive action confirmations",
            needles=("confirm_destructive",),
            detail="Destructive actions in the UI require an explicit confirmation preference by default.",
            recommendation="Keep human confirmation and clear impact previews for high-risk agent actions.",
        ),
        _source_control(
            root,
            "web/server.py",
            category="ASI10:2026",
            control_id="asi10_session_revocation",
            title="Session expiry and logout cleanup",
            needles=("expires_at", "Clear-Site-Data", "del_cookie"),
            detail="Sessions expire automatically and logout clears cookies and site data.",
            recommendation="Support rapid revocation and anomaly detection for runaway or compromised agents.",
        ),
        _source_control(
            root,
            "web/logs.py",
            category="ASI10:2026",
            control_id="asi10_audit_trail",
            title="Persistent agent activity audit trail",
            needles=("class EventLog", "def append"),
            detail="Security-relevant events are recorded in a persistent audit log with secret redaction.",
            recommendation="Log agent decisions and tool calls with traceable identifiers for investigation.",
        ),
    ]


def _agentic_runtime_checks(context: OwaspRuntimeContext) -> list[dict[str, Any]]:
    """Evaluate runtime controls for agent identity and rogue-agent containment."""
    return [
        _check(
            "ASI03:2026",
            "asi03_runtime_auth",
            "Authenticated agent boundary",
            "pass" if context.auth_required else "warn",
            (
                "Authentication is required before agent-like actions can be triggered."
                if context.auth_required
                else "Local loopback mode: actions are reachable without authentication."
            ),
            "Run nadzoring web auth setup and keep remote exposure authenticated.",
            scope="runtime",
        ),
        _check(
            "ASI10:2026",
            "asi10_runtime_totp",
            "Multi-factor operator verification",
            "pass" if context.totp_enabled else "warn",
            (
                "TOTP is enabled for operators controlling automation."
                if context.totp_enabled
                else "TOTP is not enabled for dashboard operators."
            ),
            "Enable TOTP in the dashboard auth store for operator actions.",
            scope="runtime",
        ),
    ]


def _risk_level(severity: str, status: str) -> str:
    """Map control severity and status to a risk level."""
    if status == "pass":
        return "low"
    if status == "fail":
        return "critical" if severity == "critical" else "high"
    if severity == "critical":
        return "high"
    return "medium" if severity in {"high", "medium"} else "low"


def _collect_findings(reports: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collect non-passing controls from framework reports, ordered by priority."""
    findings: list[dict[str, Any]] = []
    for report in reports:
        for category in report.get("categories", []):
            for check in category.get("checks", []):
                if check["status"] == "pass":
                    continue
                findings.append({
                    "framework": report.get("framework", ""),
                    "framework_version": report.get("version", ""),
                    "category": category.get("id", ""),
                    "category_name": category.get("name", ""),
                    "control_id": check.get("id", ""),
                    "title": check.get("title", ""),
                    "status": check.get("status", ""),
                    "severity": check.get("severity", "medium"),
                    "risk": _risk_level(str(check.get("severity", "medium")), str(check.get("status", "warn"))),
                    "scope": check.get("scope", "project"),
                    "detail": check.get("detail", ""),
                    "recommendation": check.get("recommendation", ""),
                })
    severity_rank = {value: index for index, value in enumerate(_SEVERITY_ORDER)}
    status_rank = {"fail": 0, "warn": 1}
    return sorted(
        findings,
        key=lambda item: (
            status_rank.get(item["status"], 2),
            severity_rank.get(item["severity"], len(_SEVERITY_ORDER)),
            item["framework"],
            item["category"],
            item["control_id"],
        ),
    )


def _build_analysis(reports: list[dict[str, Any]]) -> dict[str, Any]:
    """Build cross-framework risk, scope and prioritized recommendation analysis."""
    findings = _collect_findings(reports)
    scope_counts = {
        scope: sum(
            1
            for report in reports
            for category in report.get("categories", [])
            for check in category.get("checks", [])
            if check.get("scope") == scope
        )
        for scope in ("project", "runtime")
    }
    risk_breakdown = {
        level: sum(
            1
            for report in reports
            for category in report.get("categories", [])
            if category.get("risk") == level
        )
        for level in ("critical", "high", "medium", "low")
    }
    recommendations: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for finding in findings:
        key = (finding["category"], finding["recommendation"])
        if not finding["recommendation"] or key in seen:
            continue
        seen.add(key)
        recommendations.append({
            "framework": finding["framework"],
            "category": finding["category"],
            "severity": finding["severity"],
            "recommendation": finding["recommendation"],
        })
    top_risk = next(
        (level for level in _SEVERITY_ORDER if risk_breakdown.get(level) and level in {"critical", "high"}),
        "low",
    )
    if not findings:
        top_risk = "low"
    return {
        "risk_level": top_risk,
        "findings": len(findings),
        "top_findings": findings[:12],
        "recommendations": recommendations[:12],
        "scope": scope_counts,
        "risk_breakdown": risk_breakdown,
    }


def _build_report(
    *,
    framework: str,
    version: str,
    categories: tuple[dict[str, str], ...],
    checks: list[dict[str, Any]],
    generated_at: str,
) -> dict[str, Any]:
    """Assemble one OWASP framework report from its categories and checks."""
    grouped: list[dict[str, Any]] = []
    for item in categories:
        category_checks = [check for check in checks if check["category"] == item["id"]]
        category_status = _category_status(category_checks)
        severity = _CATEGORY_SEVERITY.get(item["id"], "medium")
        grouped.append({
            **item,
            "framework": framework,
            "severity": severity,
            "risk": _risk_level(severity, category_status),
            "status": category_status,
            "checks": category_checks,
            "passed": sum(1 for check in category_checks if check["status"] == "pass"),
            "total": len(category_checks),
        })
    counts = {
        status: sum(1 for check in checks if check["status"] == status)
        for status in ("pass", "warn", "fail")
    }
    total = len(checks)
    score = round(counts["pass"] / total * 100) if total else 0
    status = "fail" if counts["fail"] else ("warn" if counts["warn"] else "pass")
    report = {
        "framework": framework,
        "version": version,
        "generated_at": generated_at,
        "status": status,
        "score": score,
        "summary": {"categories": len(grouped), "total": total, **counts},
        "categories": grouped,
    }
    report["analysis"] = _build_analysis([report])
    return report


def audit_owasp_top10(
    project_root: str | Path | None = None,
    *,
    runtime: OwaspRuntimeContext | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Audit Nadzoring against the latest OWASP Top 10 web edition (2025).

    Args:
        project_root: Package source root to inspect; defaults to the installed
            ``nadzoring`` package directory.
        runtime: Current dashboard configuration for runtime hardening checks.
        now: Optional clock value for deterministic reports.

    Returns:
        Structured compliance report with per-category checks, status, score
        and summary counts.
    """
    root = Path(project_root) if project_root is not None else OWASP_SOURCE_ROOT
    context = runtime or OwaspRuntimeContext()
    generated = (now or datetime.now(UTC)).isoformat()
    checks = [*_web_project_checks(root), *_web_runtime_checks(context)]
    return _build_report(
        framework="OWASP Top 10:2025",
        version=OWASP_WEB_VERSION,
        categories=OWASP_TOP10_2025,
        checks=checks,
        generated_at=generated,
    )


def audit_genai_owasp(
    project_root: str | Path | None = None,
    *,
    runtime: OwaspRuntimeContext | None = None,
    now: datetime | None = None,
    framework: str = "genai",
) -> dict[str, Any]:
    """Audit Nadzoring against OWASP GenAI LLM and Agentic Top 10:2026.

    Args:
        project_root: Package source root to inspect.
        runtime: Current dashboard configuration for runtime checks.
        now: Optional clock value for deterministic reports.
        framework: ``genai`` (both tracks), ``llm`` or ``agentic``.

    Returns:
        Structured report with one or two framework entries and flattened
        categories.
    """
    if framework not in {"genai", "llm", "agentic"}:
        raise ValueError("framework must be one of: genai, llm, agentic")
    root = Path(project_root) if project_root is not None else OWASP_SOURCE_ROOT
    context = runtime or OwaspRuntimeContext()
    generated = (now or datetime.now(UTC)).isoformat()
    reports: list[dict[str, Any]] = []
    if framework in {"genai", "llm"}:
        reports.append(
            _build_report(
                framework="OWASP GenAI LLM Top 10:2026",
                version=OWASP_GENAI_VERSION,
                categories=OWASP_LLM_TOP10_2026,
                checks=[*_genai_checks(root), *_genai_runtime_checks(context)],
                generated_at=generated,
            )
        )
    if framework in {"genai", "agentic"}:
        reports.append(
            _build_report(
                framework="OWASP Top 10 for Agentic Applications 2026",
                version=OWASP_GENAI_VERSION,
                categories=OWASP_AGENTIC_TOP10_2026,
                checks=[*_agentic_checks(root), *_agentic_runtime_checks(context)],
                generated_at=generated,
            )
        )
    return _combine_reports(
        framework="OWASP GenAI/Agentic 2026",
        version=OWASP_GENAI_VERSION,
        reports=reports,
        generated_at=generated,
    )


def _combine_reports(
    *,
    framework: str,
    version: str,
    reports: list[dict[str, Any]],
    generated_at: str,
) -> dict[str, Any]:
    """Combine one or more framework reports into one aggregate report."""
    categories = [category for report in reports for category in report["categories"]]
    all_checks = [check for report in reports for category in report["categories"] for check in category["checks"]]
    counts = {
        status: sum(1 for check in all_checks if check["status"] == status)
        for status in ("pass", "warn", "fail")
    }
    total = len(all_checks)
    score = round(counts["pass"] / total * 100) if total else 0
    status = "fail" if counts["fail"] else ("warn" if counts["warn"] else "pass")
    return {
        "framework": framework,
        "version": version,
        "generated_at": generated_at,
        "status": status,
        "score": score,
        "summary": {
            "frameworks": len(reports),
            "categories": len(categories),
            "total": total,
            **counts,
        },
        "frameworks": reports,
        "categories": categories,
        "analysis": _build_analysis(reports),
    }


def audit_owasp_2026(
    project_root: str | Path | None = None,
    *,
    runtime: OwaspRuntimeContext | None = None,
    now: datetime | None = None,
    framework: str = "all",
) -> dict[str, Any]:
    """Run the combined OWASP 2026 audit across web, GenAI LLM and Agentic tracks.

    Args:
        project_root: Package source root to inspect.
        runtime: Current dashboard configuration for runtime checks.
        now: Optional clock value for deterministic reports.
        framework: ``all``, ``web``, ``genai``, ``llm`` or ``agentic``.

    Returns:
        Aggregate report with per-framework reports and flattened categories.
    """
    if framework not in {"all", "web", "genai", "llm", "agentic"}:
        raise ValueError("framework must be one of: all, web, genai, llm, agentic")
    root = Path(project_root) if project_root is not None else OWASP_SOURCE_ROOT
    context = runtime or OwaspRuntimeContext()
    generated = (now or datetime.now(UTC)).isoformat()
    reports: list[dict[str, Any]] = []
    if framework in {"all", "web"}:
        reports.append(audit_owasp_top10(root, runtime=context, now=now))
    if framework in {"all", "genai", "llm", "agentic"}:
        genai_selection = "genai" if framework in {"all", "genai"} else framework
        genai_report = audit_genai_owasp(root, runtime=context, now=now, framework=genai_selection)
        reports.extend(genai_report["frameworks"])
    return _combine_reports(
        framework="OWASP 2026 (Web 2025 + GenAI LLM 2026 + Agentic 2026)",
        version=OWASP_VERSION,
        reports=reports,
        generated_at=generated,
    )


def _markdown_text(value: Any) -> str:
    """Sanitise text for inline Markdown tables and bullet lists."""
    return str(value or "").replace("\r", " ").replace("\n", " ").replace("|", "\\|").strip()


def owasp_markdown(report: dict[str, Any]) -> str:
    """Render an OWASP audit report as downloadable Markdown.

    Args:
        report: Value returned by :func:`audit_owasp_top10`,
            :func:`audit_genai_owasp` or :func:`audit_owasp_2026`.

    Returns:
        Markdown document with summary, priority findings, framework sections,
        category controls, evidence and recommendations.
    """
    framework = _markdown_text(report.get("framework", "OWASP"))
    version = _markdown_text(report.get("version", ""))
    summary = report.get("summary", {})
    lines = [
        f"# {framework} {version}".strip(),
        "",
        f"- Generated: {_markdown_text(report.get('generated_at', ''))}",
        f"- Status: {_markdown_text(report.get('status', 'unknown'))}",
        f"- Score: {report.get('score', 0)}%",
        (
            f"- Controls: {summary.get('pass', 0)} passed, {summary.get('warn', 0)} warnings, "
            f"{summary.get('fail', 0)} failed of {summary.get('total', 0)}"
        ),
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Frameworks | {summary.get('frameworks', 1)} |",
        f"| Categories | {summary.get('categories', len(report.get('categories', [])))} |",
        f"| Passed | {summary.get('pass', 0)} |",
        f"| Warnings | {summary.get('warn', 0)} |",
        f"| Failed | {summary.get('fail', 0)} |",
        f"| Score | {report.get('score', 0)}% |",
        "",
    ]
    analysis = report.get("analysis") or {}
    top_findings = analysis.get("top_findings") or []
    lines.extend(("## Priority findings", ""))
    if top_findings:
        lines.extend([
            "| Status | Severity | Framework | Category | Finding |",
            "| --- | --- | --- | --- | --- |",
        ])
        lines.extend(
            [
                (
                    f"| {_markdown_text(finding.get('status'))} | {_markdown_text(finding.get('severity'))} | "
                    f"{_markdown_text(finding.get('framework'))} | {_markdown_text(finding.get('category'))} | "
                    f"{_markdown_text(finding.get('title'))}: {_markdown_text(finding.get('detail'))} |"
                )
                for finding in top_findings
            ]
        )
    else:
        lines.append("No failing or warning controls were found.")
    lines.append("")
    frameworks = report.get("frameworks") or [report]
    for item in frameworks:
        item_summary = item.get("summary", {})
        lines.extend([
            f"## {_markdown_text(item.get('framework', 'OWASP'))} {_markdown_text(item.get('version', ''))}".strip(),
            "",
            (
                f"Status: **{_markdown_text(item.get('status', 'unknown'))}** · "
                f"Score: **{item.get('score', 0)}%** · "
                f"Passed: {item_summary.get('pass', 0)} / {item_summary.get('total', 0)}"
            ),
            "",
        ])
        for category in item.get("categories", []):
            lines.extend([
                (
                    f"### {_markdown_text(category.get('id'))} — {_markdown_text(category.get('name'))} "
                    f"({_markdown_text(category.get('status'))}, risk "
                    f"{_markdown_text(category.get('risk', 'low'))})"
                ),
                "",
            ])
            if category.get("summary"):
                lines.extend((_markdown_text(category["summary"]), ""))
            for check in category.get("checks", []):
                lines.append(

                        f"- **[{_markdown_text(check.get('status', 'warn')).upper()}]** "
                        f"{_markdown_text(check.get('title', check.get('id', '')))} "
                        f"(`{_markdown_text(check.get('scope', 'project'))}`, severity "
                        f"{_markdown_text(check.get('severity', 'medium'))}): "
                        f"{_markdown_text(check.get('detail', ''))}"

                )
                if check.get("status") != "pass" and check.get("recommendation"):
                    lines.append(f"  - Recommendation: {_markdown_text(check['recommendation'])}")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _category_status(checks: list[dict[str, Any]]) -> str:
    """Aggregate category status from its control results."""
    statuses = {check["status"] for check in checks}
    if "fail" in statuses:
        return "fail"
    if "warn" in statuses:
        return "warn"
    return "pass"


def owasp_rows(report: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten an OWASP audit report into table-friendly category rows.

    Args:
        report: Value returned by any audit function in this module.

    Returns:
        One row per category with framework, counts and findings.
    """
    rows: list[dict[str, Any]] = []
    for category in report.get("categories", []):
        checks = category.get("checks", [])
        findings = [
            f"{check.get('title', check.get('id', ''))}: {check.get('detail', '')}"
            for check in checks
            if check.get("status") != "pass"
        ]
        rows.append({
            "framework": category.get("framework", report.get("framework", "")),
            "category": category.get("id", ""),
            "name": category.get("name", ""),
            "status": category.get("status", ""),
            "severity": category.get("severity", "medium"),
            "risk": category.get("risk", "low"),
            "passed": category.get("passed", 0),
            "total": category.get("total", len(checks)),
            "findings": "; ".join(findings) or "All controls passed",
        })
    return rows
