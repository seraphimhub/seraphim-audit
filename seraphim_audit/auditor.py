from __future__ import annotations

from datetime import datetime, timezone

from seraphim_audit import __version__
from seraphim_audit.checks.crawler import crawl
from seraphim_audit.checks.dns import check_dns
from seraphim_audit.checks.http import DEFAULT_USER_AGENT, check_http_headers, fetch_url
from seraphim_audit.checks.scoring import calculate_score, summarize
from seraphim_audit.checks.tls import check_tls
from seraphim_audit.models import AuditResult, Finding, PageSnapshot, sort_findings
from seraphim_audit.safety import normalize_target


def run_audit(
    target: str,
    timeout: float = 8.0,
    max_pages: int = 5,
    delay: float = 0.2,
    crawl_enabled: bool = True,
    user_agent: str = DEFAULT_USER_AGENT,
) -> AuditResult:
    normalized_url = normalize_target(target)
    started_at = datetime.now(timezone.utc)
    findings: list[Finding] = []
    pages: list[PageSnapshot] = []
    metadata: dict[str, object] = {
        "tool": "seraphim-audit",
        "version": __version__,
        "mode": "non-destructive authorized audit",
        "max_pages": max_pages,
        "timeout": timeout,
    }

    addresses, dns_findings = check_dns(normalized_url, timeout=timeout)
    findings.extend(dns_findings)
    metadata["resolved_addresses"] = addresses

    tls_metadata, tls_findings = check_tls(normalized_url, timeout=timeout)
    findings.extend(tls_findings)
    metadata["tls"] = tls_metadata

    if crawl_enabled:
        http_snapshots, pages, crawl_findings = crawl(
            normalized_url,
            timeout=timeout,
            max_pages=max_pages,
            delay=delay,
            user_agent=user_agent,
        )
        findings.extend(crawl_findings)
        if http_snapshots:
            findings.extend(check_http_headers(http_snapshots[0]))
    else:
        snapshot = fetch_url(normalized_url, timeout=timeout, user_agent=user_agent)
        findings.extend(check_http_headers(snapshot))
        pages.append(
            PageSnapshot(
                url=snapshot.requested_url,
                status=snapshot.status,
                final_url=snapshot.final_url,
                content_type=snapshot.content_type,
                error=snapshot.error,
            )
        )

    findings = _dedupe(sort_findings(findings))
    finished_at = datetime.now(timezone.utc)
    return AuditResult(
        target=target,
        normalized_url=normalized_url,
        started_at=started_at,
        finished_at=finished_at,
        score=calculate_score(findings),
        summary=summarize(findings),
        findings=findings,
        pages=pages,
        metadata=metadata,
    )


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, str | None, str]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.id, finding.url, finding.evidence)
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique

