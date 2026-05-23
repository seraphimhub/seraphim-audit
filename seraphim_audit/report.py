from __future__ import annotations

import json

from seraphim_audit import __app_name__, __author__, __version__
from seraphim_audit.models import AuditResult


def render_report(result: AuditResult, output_format: str) -> str:
    if output_format == "json":
        return json.dumps(result.to_dict(), indent=2, sort_keys=True)
    if output_format == "markdown":
        return render_markdown(result)
    return render_text(result)


def render_text(result: AuditResult) -> str:
    lines = [
        f"{__app_name__} v{__version__}",
        f"Author: {__author__}",
        f"Target: {result.normalized_url}",
        f"Score: {result.score}/100",
        f"Duration: {result.duration_seconds}s",
        (
            "Summary: "
            f"critical={result.summary['critical']} "
            f"high={result.summary['high']} "
            f"medium={result.summary['medium']} "
            f"low={result.summary['low']} "
            f"info={result.summary['info']} "
            f"total={result.summary['total']}"
        ),
        "",
        "Pages:",
    ]
    for page in result.pages:
        title = f" title={page.title!r}" if page.title else ""
        error = f" error={page.error!r}" if page.error else ""
        lines.append(f"- [{page.status}] {page.final_url}{title}{error}")

    lines.extend(["", "Findings:"])
    if not result.findings:
        lines.append("- No findings.")
    for finding in result.findings:
        lines.extend(
            [
                f"- [{finding.severity.upper()}] {finding.title}",
                f"  ID: {finding.id}",
                f"  Category: {finding.category}",
                f"  URL: {finding.url or result.normalized_url}",
                f"  Evidence: {finding.evidence}",
                f"  Recommendation: {finding.recommendation}",
            ]
        )
    return "\n".join(lines)


def render_markdown(result: AuditResult) -> str:
    lines = [
        f"# {__app_name__} Report",
        "",
        f"- Author: {__author__}",
        f"- Target: `{result.normalized_url}`",
        f"- Score: `{result.score}/100`",
        f"- Duration: `{result.duration_seconds}s`",
        (
            "- Summary: "
            f"critical `{result.summary['critical']}`, "
            f"high `{result.summary['high']}`, "
            f"medium `{result.summary['medium']}`, "
            f"low `{result.summary['low']}`, "
            f"info `{result.summary['info']}`"
        ),
        "",
        "## Pages",
        "",
    ]
    for page in result.pages:
        title = f" - {page.title}" if page.title else ""
        lines.append(f"- `{page.status}` `{page.final_url}`{title}")

    lines.extend(["", "## Findings", ""])
    if not result.findings:
        lines.append("- No findings.")
    for finding in result.findings:
        lines.extend(
            [
                f"### [{finding.severity.upper()}] {finding.title}",
                "",
                f"- ID: `{finding.id}`",
                f"- Category: `{finding.category}`",
                f"- URL: `{finding.url or result.normalized_url}`",
                f"- Evidence: `{finding.evidence}`",
                f"- Recommendation: {finding.recommendation}",
                "",
            ]
        )
    return "\n".join(lines)

