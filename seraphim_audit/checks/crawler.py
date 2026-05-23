from __future__ import annotations

import time
from collections import deque
from urllib.parse import urldefrag, urlparse

from seraphim_audit.checks.content import check_content, is_html
from seraphim_audit.checks.http import HttpSnapshot, fetch_url
from seraphim_audit.models import Finding, PageSnapshot


def crawl(
    start_url: str,
    timeout: float,
    max_pages: int,
    delay: float,
    user_agent: str,
) -> tuple[list[HttpSnapshot], list[PageSnapshot], list[Finding]]:
    origin = _origin(start_url)
    queue: deque[str] = deque([start_url])
    visited: set[str] = set()
    snapshots: list[HttpSnapshot] = []
    pages: list[PageSnapshot] = []
    findings: list[Finding] = []

    while queue and len(visited) < max_pages:
        url = queue.popleft()
        canonical = _canonical(url)
        if canonical in visited:
            continue
        if _origin(canonical) != origin:
            continue

        visited.add(canonical)
        snapshot = fetch_url(canonical, timeout=timeout, user_agent=user_agent)
        snapshots.append(snapshot)

        title = None
        links: set[str] = set()
        if snapshot.body and is_html(snapshot):
            title, links, content_findings = check_content(snapshot)
            findings.extend(content_findings)
            for link in sorted(links):
                candidate = _canonical(link)
                if _origin(candidate) == origin and candidate not in visited:
                    queue.append(candidate)

        pages.append(
            PageSnapshot(
                url=canonical,
                status=snapshot.status,
                final_url=snapshot.final_url,
                title=title,
                content_type=snapshot.content_type,
                error=snapshot.error,
            )
        )

        if delay > 0 and queue and len(visited) < max_pages:
            time.sleep(delay)

    return snapshots, pages, findings


def _origin(url: str) -> str:
    parsed = urlparse(url)
    port = parsed.port
    netloc = parsed.hostname or parsed.netloc
    if port:
        netloc = f"{netloc}:{port}"
    return f"{parsed.scheme}://{netloc}".lower()


def _canonical(url: str) -> str:
    clean, _fragment = urldefrag(url)
    parsed = urlparse(clean)
    if parsed.scheme not in {"http", "https"}:
        return clean
    path = parsed.path or "/"
    netloc = parsed.netloc
    return parsed._replace(path=path, netloc=netloc, fragment="").geturl()

