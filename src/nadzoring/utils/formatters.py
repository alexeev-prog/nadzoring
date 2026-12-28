"""Output formatting utilities for CLI commands."""

import json
import shutil
from collections.abc import Sequence
from csv import DictWriter
from datetime import UTC, datetime
from io import StringIO
from pathlib import Path
from typing import Any, Literal

import click
import tabulate
import yaml

from nadzoring.network_base.port_scanner import ScanResult

type OutputFormat = Literal["table", "json", "csv", "html", "html_table", "yaml", "markdown"]
"""Valid output format types for CLI commands."""

type RecordData = dict[str, Any]
"""Type alias for DNS record data structures."""

_HTML_STYLES = """\
    body { font-family: Arial, sans-serif; margin: 20px; }
    table { border-collapse: collapse; width: 100%; }
    th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
    th { background-color: #4CAF50; color: white; }
    tr:nth-child(even) { background-color: #f2f2f2; }
    .critical { color: red; font-weight: bold; }
    .high { color: red; }
    .medium { color: orange; }
    .low { color: green; }"""

_CRITICAL_TERMS: frozenset[str] = frozenset(("CRITICAL", "HIGH", "POISONED", "ERROR", "NXDOMAIN"))
_WARNING_TERMS: frozenset[str] = frozenset(("MEDIUM", "WARNING", "MISMATCH", "TTL_DIFF"))
_INFO_TERMS: frozenset[str] = frozenset(("LOW", "INFO", "REFERENCE", "CLEAN"))
_POSITIVE_TERMS: frozenset[str] = frozenset(("yes", "up", "passed", "good", "healthy"))
_MAX_COLUMN_WIDTH: int = 80
_YAML_WIDTH: int = 120
_HEALTH_GOOD_SCORE: int = 80
_HEALTH_WARN_SCORE: int = 50


def get_terminal_width() -> int:
    """
    Return the current terminal width in columns.

    Falls back to a sensible default when the terminal size cannot be
    determined.

    Returns:
        Number of columns available in the terminal.

    """
    return shutil.get_terminal_size().columns


def truncate_string(text: str, max_width: int, placeholder: str = "...") -> str:
    """
    Truncate *text* to fit within *max_width* characters.

    If *text* is already within the limit it is returned unchanged. Otherwise
    it is shortened and *placeholder* is appended to signal truncation.

    Args:
        text: The string to truncate.
        max_width: Maximum allowed length in characters.
        placeholder: Suffix appended to truncated strings. Defaults to
            ``"..."``.

    Returns:
        Original string when within limits; truncated string with
        placeholder otherwise.

    Examples:
        >>> truncate_string("very long string", 10)
        'very lo...'

    """
    if len(text) <= max_width:
        return text
    return text[: max_width - len(placeholder)] + placeholder


def colorize_value(value: Any, *, no_color: bool = False) -> str:
    r"""
    Apply ANSI colour formatting to a value based on its semantic meaning.

    Colours are chosen by matching the uppercased string against severity
    keyword sets:

    * Red/bold — critical/error terms (``CRITICAL``, ``HIGH``, …)
    * Yellow/bold — warning terms (``MEDIUM``, ``WARNING``, …)
    * Green — informational/positive terms (``LOW``, ``yes``, ``up``, …)

    Args:
        value: Value to format. Converted to ``str`` before matching.
        no_color: When ``True`` colours are disabled and the plain string
            is returned. Defaults to ``False``.

    Returns:
        ANSI-coloured string, or a plain string when *no_color* is ``True``
        or the value does not match any keyword set.

    Examples:
        >>> colorize_value("CRITICAL")
        '\x1b[1;31mCRITICAL\x1b[0m'

    """
    value_str = str(value)

    if no_color or not isinstance(value, str):
        return value_str

    upper: str = value.upper()
    lower: str = value.lower()

    if upper in _CRITICAL_TERMS:
        return str(click.style(value_str, fg="red", bold=True))
    if upper in _WARNING_TERMS:
        return str(click.style(value_str, fg="yellow", bold=True))
    if upper in _INFO_TERMS or lower in _POSITIVE_TERMS:
        return str(click.style(value_str, fg="green"))

    return value_str


def print_results_table(
    data: Sequence[dict[str, Any]],
    tablefmt: str = "simple_grid",
    *,
    no_color: bool = False,
) -> None:
    """
    Print a formatted table that fits the current terminal width.

    Column widths are calculated automatically; special DNS record type
    columns (``TXT``, ``AAAA``, etc.) have predefined maximum widths.

    Args:
        data: Rows to display. Each dict must have the same keys.
        tablefmt: ``tabulate`` format string. Defaults to
            ``"simple_grid"``.
        no_color: Disable colour formatting when ``True``. Defaults to
            ``False``.

    """
    if not data:
        click.echo("No results to display")
        return

    if not no_color:
        data = [{key: colorize_value(value) for key, value in row.items()} for row in data]

    headers: list[str] = list(data[0].keys())
    min_widths: dict[str, int] = {header: len(header) for header in headers}
    special_limits: dict[str, int] = {
        "TXT": 60,
        "AAAA": 40,
        "A": 30,
        "MX": 40,
        "NS": 40,
        "SOA": 60,
    }
    max_widths: dict[str, int] = {
        header: special_limits.get(header, _MAX_COLUMN_WIDTH)
        for header in headers
    }
    borders: int = len(headers) * 3 + 1
    available: int = get_terminal_width() - borders

    widths: list[int] = (
        [min_widths[header] for header in headers]
        if available <= 0
        else _calculate_column_widths(headers, min_widths, max_widths, available)
    )

    truncated: list[dict[str, Any]] = [
        {
            header: "\n".join(
                truncate_string(line, widths[index])
                for line in str(row.get(header, "")).split("\n")
            )
            for index, header in enumerate(headers)
        }
        for row in data
    ]

    try:
        output_table: str = tabulate.tabulate(
            truncated,
            headers="keys",
            tablefmt=tablefmt,
            stralign="left",
            numalign="left",
            disable_numparse=True,
        )
    except Exception:
        output_table = tabulate.tabulate(truncated, headers="keys", tablefmt="simple_grid")

    click.echo(output_table)


def _calculate_column_widths(
    headers: list[str],
    min_widths: dict[str, int],
    max_widths: dict[str, int],
    available: int,
) -> list[int]:
    """
    Distribute *available* width across columns, respecting per-column limits.

    Extra space beyond the minimum widths is divided equally; the result is
    clamped to each column's maximum. If the total still exceeds *available*,
    the widest columns are trimmed first.

    Args:
        headers: Column header names (defines ordering).
        min_widths: Minimum character width per column.
        max_widths: Maximum character width per column.
        available: Total character budget for all columns combined.

    Returns:
        List of integer column widths in the same order as *headers*.

    """
    total_min: int = sum(min_widths.values())

    if total_min >= available:
        return [min_widths[header] for header in headers]

    extra: float = (available - total_min) / len(headers)
    col_widths: dict[str, int] = {
        header: min(int(min_widths[header] + extra), max_widths[header])
        for header in headers
    }

    return [col_widths[header] for header in headers]


def print_csv_table(data: Sequence[dict[str, Any]]) -> None:
    """
    Print *data* in CSV format to standard output.

    Args:
        data: Rows to format. All dicts should share the same keys for
            well-formed CSV output.

    Examples:
        >>> print_csv_table([{"domain": "example.com", "ip": "1.2.3.4"}])
        domain,ip
        example.com,1.2.3.4

    """
    if not data:
        click.echo("No data to display")
        return

    output = StringIO()
    writer: DictWriter[str] = DictWriter(output, fieldnames=data[0].keys())
    writer.writeheader()
    writer.writerows(data)
    click.echo(output.getvalue())


def _build_html_page(title: str, html_table: str) -> str:
    """
    Wrap an HTML table fragment in a complete, styled HTML page.

    Args:
        title: Page ``<title>`` and ``<h1>`` heading text.
        html_table: Raw HTML ``<table>`` string to embed.

    Returns:
        Complete HTML document as a string.

    """
    timestamp: str = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S")
    return f"""<!DOCTYPE html>
<html>
<head>
    <title>{title}</title>
    <style>
{_HTML_STYLES}
    </style>
</head>
<body>
    <h1>{title}</h1>
    <p>Generated: {timestamp}</p>
    {html_table}
</body>
</html>"""


def print_html_table(data: Sequence[dict[str, Any]], *, full_page: bool = False) -> None:
    """
    Print results as an HTML table or complete HTML page.

    Args:
        data: Rows to render as an HTML table.
        full_page: When ``True`` a complete HTML document with inline CSS
            styling is generated. When ``False`` only the ``<table>``
            element is printed. Defaults to ``False``.

    """
    if not data:
        return

    html_table: str = tabulate.tabulate(data, headers="keys", tablefmt="html")

    if full_page:
        click.echo(_build_html_page("Nadzoring Results", html_table))
    else:
        click.echo(html_table)


def _markdown_cell(value: Any) -> str:
    """Render one Markdown table cell."""
    text = str(value).replace("|", r"\|").replace("\n", "<br>")
    return text or " "


def print_markdown_table(data: Sequence[dict[str, Any]]) -> None:
    """
    Print *data* as a GitHub-flavoured Markdown table.

    Values are escaped so that pipe characters do not break the table layout;
    newlines inside a cell are rendered as ``<br>``.

    Args:
        data: Rows to render. All dicts should share the same keys.

    Examples:
        >>> print_markdown_table([{"domain": "example.com", "status": "ok"}])
        | domain | status |
        | --- | --- |
        | example.com | ok |

    """
    if not data:
        click.echo("No data to display")
        return

    headers: list[str] = list(data[0].keys())

    click.echo("| {} |".format(" | ".join(headers)))
    click.echo("| {} |".format(" | ".join("---" for _ in headers)))
    for row in data:
        cells = " | ".join(_markdown_cell(row.get(header, "")) for header in headers)
        click.echo(f"| {cells} |")


def _write_structured_results(data: Any, file_path: Path, fileformat: str) -> None:
    """Write CSV, HTML or Markdown output to *file_path*."""
    if fileformat == "csv":
        with file_path.open("w", encoding="utf-8", newline="") as file_handle:
            if data:
                writer = DictWriter(file_handle, fieldnames=data[0].keys())
                writer.writeheader()
                writer.writerows(data)
    elif fileformat == "html":
        html_table = tabulate.tabulate(data, headers="keys", tablefmt="html")
        file_path.write_text(
            _build_html_page("Nadzoring Analysis Results", html_table),
            encoding="utf-8",
        )
    elif fileformat == "html_table":
        file_path.write_text(
            tabulate.tabulate(data, headers="keys", tablefmt="html"),
            encoding="utf-8",
        )
    else:
        headers = list(data[0].keys()) if data else []
        header_row = "| {} |".format(" | ".join(headers))
        separator_row = "| {} |".format(" | ".join("---" for _ in headers))
        lines = [header_row, separator_row]
        for row in data:
            rendered_cells: list[str] = []
            for header in headers:
                cell_value = str(row.get(header, "")).replace("|", r"\|").replace("\n", "<br>")
                rendered_cells.append(cell_value)
            lines.append("| {} |".format(" | ".join(rendered_cells)))
        file_path.write_text("{}\n".format("\n".join(lines)), encoding="utf-8")


def _write_results(data: Any, filename: str, fileformat: str) -> None:
    """Serialize results and write the destination file."""
    file_path = Path(filename)
    file_path.parent.mkdir(parents=True, exist_ok=True)

    if fileformat == "json":
        with file_path.open("w", encoding="utf-8") as file_handle:
            json.dump(data, file_handle, indent=2, ensure_ascii=False, default=str)
    elif fileformat == "yaml":
        with file_path.open("w", encoding="utf-8") as file_handle:
            yaml.dump(
                data,
                file_handle,
                allow_unicode=True,
                default_flow_style=False,
                sort_keys=False,
                indent=2,
                width=_YAML_WIDTH,
            )
    elif fileformat in {"csv", "html", "html_table", "markdown"}:
        _write_structured_results(data, file_path, fileformat)
    else:
        file_path.write_text(
            tabulate.tabulate(data, headers="keys", tablefmt="grid"),
            encoding="utf-8",
        )

    click.secho(f"Results saved to {file_path}", fg="green")


def save_results(
    data: Any,
    filename: str,
    fileformat: str,
) -> None:
    """
    Save command results to a file in the specified format.

    Creates parent directories automatically when they do not exist.
    Errors are reported to stderr via :func:`click.secho` rather than
    raising exceptions so that the CLI remains user-friendly.

    Args:
        data: Data to persist. Structure depends on *fileformat*:
            JSON / YAML — any serialisable object; CSV / HTML — list of
            dicts with consistent keys.
        filename: Destination file path.
        fileformat: One of ``"json"``, ``"yaml"``, ``"csv"``, ``"html"``,
            ``"html_table"``, or any other value (falls back to plain
            ``tabulate`` grid output).

    """
    try:
        _write_results(data, filename, fileformat)
    except PermissionError:
        click.secho(f"Permission denied: cannot write to {filename}", fg="red", err=True)
    except OSError as exc:
        click.secho(f"OS error while saving results: {exc}", fg="red", err=True)
    except Exception as exc:
        click.secho(f"Failed to save results: {exc}", fg="red", err=True)


def format_dns_record(
    results: Sequence[dict[str, Any]],
    style: str = "standard",
    *,
    show_ttl: bool = False,
) -> list[dict[str, Any]]:
    """
    Format DNS records into a display-ready list of dicts.

    Args:
        results: Raw DNS query results. Each item must contain
            ``domain`` and ``records`` keys.
        style: Output style — ``"short"`` produces one row per record
            value; any other value produces one row per domain.
        show_ttl: When ``True``, TTL values are appended to each record
            string in standard style. Defaults to ``False``.

    Returns:
        Formatted records ready for display.

    Examples:
        >>> data = [{"domain": "example.com", "records": {"A": {"records": ["1.2.3.4"]}}}]
        >>> format_dns_record(data, style="standard")
        [{'domain': 'example.com', 'A': '1.2.3.4'}]
        >>> format_dns_record(data, style="short")
        [{'domain': 'example.com', 'type': 'A', 'value': '1.2.3.4'}]

    """
    if style == "short":
        short_rows: list[dict[str, Any]] = []
        for short_result in results:
            for record_type, record_data in short_result["records"].items():
                short_rows.extend({
                    "domain": short_result["domain"],
                    "type": record_type,
                    "value": short_record,
                } for short_record in record_data.get("records", []))
        return short_rows

    formatted: list[dict[str, Any]] = []

    for result in results:
        row: dict[str, Any] = {"domain": result["domain"]}

        for rtype, data in result["records"].items():
            if data.get("records"):
                if show_ttl and data.get("ttl"):
                    values: list[str] = [
                        f"{ttl_record} (TTL: {data['ttl']}s)" for ttl_record in data["records"]
                    ]
                else:
                    values = data["records"]
                row[rtype] = "\n".join(values)
            elif data.get("error"):
                row[rtype] = f"[{data['error']}]"
            else:
                row[rtype] = "None"

        formatted.append(row)

    return formatted


def format_scan_results(results: list[ScanResult], *, show_closed: bool) -> list[dict[str, Any]]:
    """
    Convert :class:`ScanResult` objects into CLI-displayable dicts.

    Public alias for the internal formatter used by network commands.

    Args:
        results: Port scan results to format.
        show_closed: When ``True``, closed/filtered ports are included
            alongside open ones.

    Returns:
        List of flat dicts with ``target``, ``ip``, ``port``, ``state``,
        ``service``, ``banner``, and ``response_time_ms`` keys.

    """
    return _format_scan_results(results, show_closed=show_closed)


def _format_scan_results(results: list[ScanResult], *, show_closed: bool) -> list[dict[str, Any]]:
    """
    Convert :class:`ScanResult` objects into CLI-displayable dicts.

    Args:
        results: Port scan results to format.
        show_closed: When ``True``, closed/filtered ports are included
            alongside open ones.

    Returns:
        List of flat dicts with ``target``, ``ip``, ``port``, ``state``,
        ``service``, ``banner``, and ``response_time_ms`` keys.

    """
    formatted: list[dict[str, Any]] = []

    for result in results:
        if not result.open_ports and not show_closed:
            formatted.append({
                "target": result.target,
                "ip": result.target_ip,
                "port": "—",
                "state": "NO OPEN PORTS",
                "service": "—",
                "banner": "—",
                "response_time_ms": "—",
            })
            continue

        for port, port_result in sorted(result.results.items()):
            if port_result.state == "open" or show_closed:
                formatted.append({
                    "target": result.target,
                    "ip": result.target_ip,
                    "port": str(port),
                    "state": port_result.state.upper(),
                    "service": port_result.service,
                    "banner": port_result.banner or "",
                    "response_time_ms": (str(port_result.response_time) if port_result.response_time else ""),
                })

    return formatted


def format_dns_trace(trace_result: dict[str, Any]) -> list[dict[str, Any]]:
    """
    Format a DNS trace result for tabular display.

    Args:
        trace_result: Raw trace dict with ``hops`` (list) and optional
            ``final_answer`` keys.

    Returns:
        List of dicts with ``hop``, ``nameserver``, ``response_time``,
        ``records``, and ``next`` columns.

    Examples:
        >>> trace = {"hops": [{"nameserver": "8.8.8.8", "response_time": 42}]}
        >>> format_dns_trace(trace)[0]["nameserver"]
        '8.8.8.8'

    """
    formatted: list[dict[str, Any]] = []
    hops: list[dict[str, Any]] = trace_result.get("hops", [])

    for hop_index, hop in enumerate(hops):
        response_time_value: Any | None = hop.get("response_time")

        if response_time_value is None:
            time_str = "timeout"
        elif isinstance(response_time_value, int | float):
            time_str = f"{response_time_value:.2f}ms"
        else:
            time_str = str(response_time_value)

        records = hop.get("records", [])
        records_str: str = (
            "\n".join(str(record_value) for record_value in records)
            if records
            else hop.get("error", "No records")
        )

        formatted.append({
            "hop": hop_index,
            "nameserver": hop.get("nameserver", "N/A"),
            "response_time": time_str,
            "records": records_str,
            "next": hop.get("next", "N/A"),
        })

    final: dict[str, Any] | None = trace_result.get("final_answer")
    if final and final not in hops:
        response_time_final = final.get("response_time")
        time_str_final: str = f"{response_time_final:.2f}ms" if response_time_final else "N/A"
        final_records = final.get("records", ["Answer received"])

        formatted.append({
            "hop": len(hops),
            "nameserver": final.get("nameserver", "N/A"),
            "response_time": time_str_final,
            "records": "\n".join(str(record_value) for record_value in final_records),
            "next": "Complete",
        })

    return formatted


def format_dns_comparison(comparison_result: dict[str, Any]) -> list[dict[str, Any]]:
    """
    Format DNS comparison results for tabular display.

    Args:
        comparison_result: Dict with a ``servers`` key mapping server
            names to per-type response data.

    Returns:
        List of dicts with ``server``, ``type``, ``response_time_ms``,
        ``records``, and ``differs`` columns.

    Examples:
        >>> comp = {"servers": {"8.8.8.8": {"A": {"records": ["1.2.3.4"]}}}}
        >>> format_dns_comparison(comp)[0]["server"]
        '8.8.8.8'

    """
    return [
        {
            "server": server,
            "type": rtype,
            "response_time_ms": data.get("response_time", "N/A"),
            "records": "\n".join(data.get("records", ["None"])),
            "differs": "✓" if data.get("differs") else " ",
        }
        for server, results in comparison_result.get("servers", {}).items()
        for rtype, data in results.items()
    ]


def format_dns_health(health_result: dict[str, Any]) -> list[dict[str, Any]]:
    """
    Format DNS health check results for tabular display.

    Args:
        health_result: Dict with ``domain``, ``score``, ``status``,
            ``issues``, ``warnings``, and ``record_scores`` keys.

    Returns:
        List of dicts: one summary row followed by per-record-type rows.

    Examples:
        >>> health = {
        ...     "domain": "example.com",
        ...     "score": 85,
        ...     "status": "healthy",
        ...     "issues": [],
        ...     "warnings": [],
        ...     "record_scores": {},
        ... }
        >>> format_dns_health(health)[0]["overall_score"]
        '85/100'

    """
    score = health_result.get("score", 0)
    summary: dict[str, Any] = {
        "domain": health_result.get("domain"),
        "overall_score": f"{score}/100",
        "status": health_result.get("status", "unknown").upper(),
        "issues": "\n".join(health_result.get("issues", ["None"])),
        "warnings": "\n".join(health_result.get("warnings", ["None"])),
    }

    rows: list[dict[str, Any]] = [summary]

    for record_type, record_score in health_result.get("record_scores", {}).items():
        status: Literal["BAD", "GOOD", "WARN"]
        if record_score >= _HEALTH_GOOD_SCORE:
            status = "GOOD"
        elif record_score >= _HEALTH_WARN_SCORE:
            status = "WARN"
        else:
            status = "BAD"
        rows.append({
            "domain": f"  {record_type}:",
            "overall_score": f"{record_score}/100",
            "status": status,
            "issues": "",
            "warnings": "",
        })

    return rows


def _inconsistency_note(inc: dict[str, Any]) -> str:
    """Build a short note for one DNS inconsistency row."""
    itype = inc["type"].replace("_", " ").title()
    if itype == "Cdn Variation":
        return f"CDN node variation - same provider: {inc.get('owner', 'Unknown')}"
    if itype == "Record Mismatch":
        control_owner = inc.get("control_owner", "Unknown")
        test_owner = inc.get("test_owner", "Unknown")
        return f"Control owner: {control_owner} | Test owner: {test_owner}"
    if itype == "Error Mismatch":
        return f"Control error: {inc['control_error']} | Test error: {inc['test_error']}"
    return f"TTL diff: {inc['diff']}s"


def _poisoning_overview_rows(poisoning_result: dict[str, Any]) -> list[dict[str, str]]:
    """Build overview rows for a DNS poisoning report."""
    cdn_detected = poisoning_result.get("cdn_detected", False)
    status_text: Literal["CDN DETECTED", "POISONING CHECK"] = "CDN DETECTED" if cdn_detected else "POISONING CHECK"
    control_records = poisoning_result.get("control_result", {}).get("records", [])
    rows: list[dict[str, str]] = [
        {
            "section": "DNS ANALYSIS",
            "detail": f"{poisoning_result.get('domain', '')} ({poisoning_result.get('record_type', 'A')})",
            "value": (
                f"{poisoning_result.get('poisoning_level', 'UNKNOWN')} "
                f"(confidence: {poisoning_result.get('confidence', 0)}%)"
            ),
            "note": status_text,
        },
        {
            "section": "CONTROL SERVER",
            "detail": (
                f"{poisoning_result.get('control_server', '')} "
                f"({poisoning_result.get('control_name', 'Unknown')}, "
                f"{poisoning_result.get('control_country', 'Unknown')})"
            ),
            "value": f"{len(control_records)} IPs",
            "note": f"Owner: {poisoning_result.get('control_owner', 'Unknown')}",
        },
    ]
    control_analysis = poisoning_result.get("control_analysis", {})
    if control_analysis:
        owners: set[str] = set(control_analysis.get("owners", []))
        owner_str: str = ", ".join(owners) if owners else "Unknown"
        rows.append({
            "section": "CONTROL IP ANALYSIS",
            "detail": (
                f"Unique: {control_analysis.get('unique', 0)} | "
                f"IPv4: {control_analysis.get('ipv4', 0)} | "
                f"IPv6: {control_analysis.get('ipv6', 0)}"
            ),
            "value": f"Owner: {owner_str}",
            "note": (
                f"Private: {control_analysis.get('private', 0)} | Reserved: {control_analysis.get('reserved', 0)}"
            ),
        })

    total = poisoning_result.get("test_servers_count", 0)
    mismatches = poisoning_result.get("mismatches", 0)
    cdn_variations = poisoning_result.get("cdn_variations", 0)
    severity = poisoning_result.get("severity", {})
    unique_ips = poisoning_result.get("unique_ips_seen", 0)
    ip_diversity = poisoning_result.get("ip_diversity", 0)
    rows.append({
        "section": "SUMMARY",
        "detail": f"Servers tested: {total}",
        "value": f"Mismatches: {mismatches} | CDN variations: {cdn_variations}",
        "note": (
            f"High: {severity.get('high', 0)} "
            f"Med: {severity.get('medium', 0)} "
            f"Low: {severity.get('low', 0)} "
            f"Info: {severity.get('info', 0)}"
        ),
    })
    if cdn_detected:
        cdn_owner = poisoning_result.get("cdn_owner", "Unknown")
        cdn_percentage = poisoning_result.get("cdn_percentage", 0)
        rows.append({
            "section": "CDN DETECTION",
            "detail": f"CDN Provider: {cdn_owner}",
            "value": f"{cdn_percentage}% of IPs match",
            "note": "Different IPs from same provider - normal CDN behavior",
        })
    rows.append({
        "section": "IP DIVERSITY",
        "detail": f"Unique IPs seen: {unique_ips}",
        "value": f"IPs outside control: {ip_diversity}",
        "note": f"Geo diversity: {poisoning_result.get('geo_diversity', 0)} countries",
    })
    return rows


def _poisoning_consensus_rows(poisoning_result: dict[str, Any]) -> list[dict[str, str]]:
    """Build consensus and analysis rows for a DNS poisoning report."""
    rows: list[dict[str, str]] = []
    consensus = poisoning_result.get("consensus_top", [])
    if consensus:
        top = consensus[0]
        rows.append({
            "section": "CONSENSUS",
            "detail": f"Most common IP: {top['ip']}",
            "value": f"{top['percentage']}% of servers",
            "note": (
                f"Owner: {top.get('owner', 'Unknown')} | "
                f"Consensus rate: {poisoning_result.get('consensus_rate', 0)}%"
            ),
        })
    if poisoning_result.get("cdn_likely"):
        rows.append({
            "section": "ANALYSIS",
            "detail": "CDN NETWORK DETECTED",
            "value": "Normal behavior",
            "note": "Different IPs per region expected - not poisoning",
        })
    elif poisoning_result.get("anycast_likely"):
        rows.append({
            "section": "ANALYSIS",
            "detail": "Anycast/GeoDNS detected",
            "value": "Normal CDN behavior",
            "note": "Different IPs per region expected",
        })
    elif poisoning_result.get("poisoning_likely"):
        rows.append({
            "section": "ANALYSIS",
            "detail": "SUSPICIOUS PATTERN",
            "value": "Possible DNS poisoning",
            "note": "All servers return same wrong IP",
        })
    return rows


def _poisoning_detail_rows(poisoning_result: dict[str, Any]) -> list[dict[str, str]]:
    """Build inconsistency detail rows for a DNS poisoning report."""
    inconsistencies = poisoning_result.get("inconsistencies", [])
    rows: list[dict[str, str]] = []
    if not inconsistencies:
        return rows
    rows.append({"section": "DETAILS", "detail": "", "value": "", "note": ""})
    for inc in inconsistencies[:5]:
        note = _inconsistency_note(inc)
        short_note = note[:60]
        display_note = f"{short_note}..." if len(note) > 60 else note
        server_name = inc.get("server_name", "Unknown")
        server_country = inc.get("server_country", "??")
        inc_type = inc["type"].replace("_", " ").title()
        inc_severity = inc["severity"].upper()
        section_label = f"  -> {inc['server']} ({server_name}, {server_country})"
        rows.append({
            "section": section_label,
            "detail": f"[{inc_severity}] {inc_type}",
            "value": "",
            "note": display_note,
        })
    return rows


def _poisoning_verdict_row(poisoning_result: dict[str, Any]) -> dict[str, str]:
    """Build the final verdict row for a DNS poisoning report."""
    cdn_detected = poisoning_result.get("cdn_detected")
    total = poisoning_result.get("test_servers_count", 0)
    mismatches = poisoning_result.get("mismatches", 0)
    if cdn_detected:
        verdict = "CLEAN (CDN DETECTED)"
        explanation = f"Different {poisoning_result.get('cdn_owner', 'Unknown')} CDN nodes - normal behavior"
    elif poisoning_result.get("poisoned"):
        verdict = "POISONED"
        explanation = f"{mismatches}/{total} servers show inconsistencies"
    else:
        verdict = "CLEAN"
        explanation = "No inconsistencies detected"
    return {
        "section": "VERDICT",
        "detail": verdict,
        "value": f"Level: {poisoning_result.get('poisoning_level', 'NONE')}",
        "note": explanation,
    }


def format_dns_poisoning(
    poisoning_result: dict[str, Any],
) -> list[dict[str, Any]]:
    """
    Build a detailed, human-readable breakdown of a DNS poisoning check.

    The result is organised into logical sections (DNS ANALYSIS, CONTROL
    SERVER, SUMMARY, CDN DETECTION, IP DIVERSITY, CONSENSUS, ANALYSIS,
    DETAILS, VERDICT) and returned as a flat list of rows suitable for
    table rendering.

    Args:
        poisoning_result: Poisoning check result dict as returned by
            :func:`nadzoring.dns_lookup.check_dns_poisoning`.

    Returns:
        List of dicts with ``section``, ``detail``, ``value``, and
        ``note`` columns.

    Examples:
        >>> result = {
        ...     "domain": "example.com",
        ...     "poisoning_level": "NONE",
        ...     "confidence": 100,
        ...     "cdn_detected": False,
        ...     "poisoned": False,
        ... }
        >>> format_dns_poisoning(result)[-1]["detail"]
        'CLEAN'

    """
    formatted: list[dict[str, str]] = _poisoning_overview_rows(poisoning_result)
    formatted.extend(_poisoning_consensus_rows(poisoning_result))
    formatted.extend(_poisoning_detail_rows(poisoning_result))
    formatted.append(_poisoning_verdict_row(poisoning_result))
    return formatted
