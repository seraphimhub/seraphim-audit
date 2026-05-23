from __future__ import annotations

import html
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

from seraphim_audit.checks.http import HttpSnapshot
from seraphim_audit.models import Finding


SECRET_PATTERNS = [
    ("AKIA[0-9A-Z]{16}", "AWS access key-like token"),
    ("AIza[0-9A-Za-z\\-_]{35}", "Google API key-like token"),
    ("xox[baprs]-[0-9A-Za-z-]{10,48}", "Slack token-like value"),
    ("eyJ[a-zA-Z0-9_-]{10,}\\.[a-zA-Z0-9_-]{10,}\\.[a-zA-Z0-9_-]{10,}", "JWT-like token"),
    ("(?i)(api[_-]?key|secret|token)\\s*[:=]\\s*['\\\"][^'\\\"]{12,}['\\\"]", "secret assignment-like value"),
]


class ParsedHtml(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.title_parts: list[str] = []
        self.in_title = False
        self.links: set[str] = set()
        self.forms: list[dict[str, object]] = []
        self.current_form: dict[str, object] | None = None
        self.comments: list[str] = []
        self.meta_generator: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = {key.lower(): value or "" for key, value in attrs}
        if tag == "title":
            self.in_title = True
        if tag in {"a", "link"} and attr.get("href"):
            self.links.add(urljoin(self.base_url, attr["href"]))
        if tag in {"script", "img", "iframe", "source"} and attr.get("src"):
            self.links.add(urljoin(self.base_url, attr["src"]))
        if tag == "form":
            self.current_form = {
                "action": urljoin(self.base_url, attr.get("action", self.base_url)),
                "method": attr.get("method", "get").lower(),
                "inputs": [],
            }
            self.forms.append(self.current_form)
        if tag == "input" and self.current_form is not None:
            inputs = self.current_form.setdefault("inputs", [])
            if isinstance(inputs, list):
                inputs.append(
                    {
                        "type": attr.get("type", "text").lower(),
                        "name": attr.get("name", ""),
                        "autocomplete": attr.get("autocomplete", ""),
                    }
                )
        if tag == "meta" and attr.get("name", "").lower() == "generator" and attr.get("content"):
            self.meta_generator = attr["content"]

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self.in_title = False
        if tag == "form":
            self.current_form = None

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data.strip())

    def handle_comment(self, data: str) -> None:
        text = " ".join(data.split())
        if text:
            self.comments.append(text)

    @property
    def title(self) -> str | None:
        value = " ".join(part for part in self.title_parts if part).strip()
        return html.unescape(value) if value else None


def parse_html(snapshot: HttpSnapshot) -> ParsedHtml:
    parser = ParsedHtml(snapshot.final_url)
    parser.feed(decode_body(snapshot.body, snapshot.content_type))
    return parser


def decode_body(body: bytes, content_type: str | None = None) -> str:
    charset = "utf-8"
    if content_type:
        match = re.search(r"charset=([A-Za-z0-9._-]+)", content_type, re.I)
        if match:
            charset = match.group(1)
    try:
        return body.decode(charset, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


def is_html(snapshot: HttpSnapshot) -> bool:
    content_type = (snapshot.content_type or "").lower()
    if "text/html" in content_type or "application/xhtml" in content_type:
        return True
    stripped = snapshot.body[:200].lstrip().lower()
    return stripped.startswith(b"<!doctype html") or stripped.startswith(b"<html")


def check_content(snapshot: HttpSnapshot) -> tuple[str | None, set[str], list[Finding]]:
    if not snapshot.body:
        return None, set(), []

    text = decode_body(snapshot.body, snapshot.content_type)
    parser = ParsedHtml(snapshot.final_url)
    if is_html(snapshot):
        parser.feed(text)

    findings: list[Finding] = []
    if parser.title and parser.title.lower().startswith("index of"):
        findings.append(
            Finding(
                id="content.directory_listing",
                title="Directory listing terlihat",
                severity="high",
                category="content",
                description="Halaman terlihat seperti directory listing web server.",
                evidence=parser.title,
                recommendation="Nonaktifkan directory listing dan batasi akses folder publik.",
                url=snapshot.final_url,
            )
        )

    _check_forms(snapshot, parser, findings)
    _check_mixed_content(snapshot, parser, findings)
    _check_generator(snapshot, parser, findings)
    _check_comments(snapshot, parser, findings)
    _check_secret_patterns(snapshot, text, findings)
    return parser.title, parser.links, findings


def _check_forms(snapshot: HttpSnapshot, parser: ParsedHtml, findings: list[Finding]) -> None:
    for form in parser.forms:
        action = str(form.get("action") or snapshot.final_url)
        method = str(form.get("method") or "get")
        inputs = form.get("inputs") or []
        password_inputs = [item for item in inputs if isinstance(item, dict) and item.get("type") == "password"]
        if password_inputs and urlparse(action).scheme != "https":
            findings.append(
                Finding(
                    id="forms.password_over_http",
                    title="Form password menuju kanal non-HTTPS",
                    severity="high",
                    category="forms",
                    description="Input password dikirim ke action yang tidak memakai HTTPS.",
                    evidence=f"method={method}, action={action}",
                    recommendation="Pastikan seluruh form autentikasi dikirim melalui HTTPS.",
                    url=snapshot.final_url,
                )
            )
        for password in password_inputs:
            autocomplete = str(password.get("autocomplete") or "").lower()
            if autocomplete not in {"current-password", "new-password", "off"}:
                findings.append(
                    Finding(
                        id="forms.password.autocomplete_unspecified",
                        title="Autocomplete password belum eksplisit",
                        severity="low",
                        category="forms",
                        description="Field password tidak menyatakan tujuan autocomplete secara eksplisit.",
                        evidence=f"action={action}",
                        recommendation="Gunakan autocomplete=current-password atau new-password sesuai konteks.",
                        url=snapshot.final_url,
                    )
                )
        if method == "post":
            names = [
                str(item.get("name", "")).lower()
                for item in inputs
                if isinstance(item, dict)
            ]
            if not any("csrf" in name or "token" in name for name in names):
                findings.append(
                    Finding(
                        id="forms.csrf.heuristic_missing",
                        title="Token CSRF tidak terlihat pada form POST",
                        severity="low",
                        category="forms",
                        description="Heuristik tidak menemukan input dengan nama csrf atau token.",
                        evidence=f"action={action}",
                        recommendation="Pastikan form POST dilindungi mekanisme anti-CSRF yang valid.",
                        url=snapshot.final_url,
                    )
                )


def _check_mixed_content(snapshot: HttpSnapshot, parser: ParsedHtml, findings: list[Finding]) -> None:
    if urlparse(snapshot.final_url).scheme != "https":
        return
    insecure_links = sorted(link for link in parser.links if urlparse(link).scheme == "http")
    if insecure_links:
        findings.append(
            Finding(
                id="content.mixed_content",
                title="Resource HTTP ditemukan pada halaman HTTPS",
                severity="medium",
                category="content",
                description="Halaman HTTPS mereferensikan resource HTTP yang dapat memicu mixed content.",
                evidence=", ".join(insecure_links[:5]),
                recommendation="Ganti semua resource internal dan pihak ketiga ke HTTPS.",
                url=snapshot.final_url,
            )
        )


def _check_generator(snapshot: HttpSnapshot, parser: ParsedHtml, findings: list[Finding]) -> None:
    if parser.meta_generator:
        findings.append(
            Finding(
                id="content.generator.disclosure",
                title="Meta generator mengungkap platform",
                severity="info",
                category="content",
                description="Meta generator dapat membantu inventaris, tetapi juga mengungkap teknologi aplikasi.",
                evidence=_truncate(parser.meta_generator),
                recommendation="Hapus meta generator bila tidak dibutuhkan.",
                url=snapshot.final_url,
            )
        )


def _check_comments(snapshot: HttpSnapshot, parser: ParsedHtml, findings: list[Finding]) -> None:
    risky = [
        comment
        for comment in parser.comments
        if re.search(r"(?i)(todo|fixme|debug|password|secret|token|api[_-]?key)", comment)
    ]
    for comment in risky[:3]:
        findings.append(
            Finding(
                id="content.comment.sensitive_hint",
                title="Komentar HTML berisi petunjuk sensitif",
                severity="low",
                category="content",
                description="Komentar HTML memuat kata kunci yang sering terkait debug atau secret.",
                evidence=_redact(_truncate(comment)),
                recommendation="Jangan publikasikan komentar debug, TODO sensitif, atau petunjuk secret di HTML.",
                url=snapshot.final_url,
            )
        )


def _check_secret_patterns(snapshot: HttpSnapshot, text: str, findings: list[Finding]) -> None:
    for pattern, label in SECRET_PATTERNS:
        match = re.search(pattern, text)
        if match:
            findings.append(
                Finding(
                    id="content.secret_pattern",
                    title="Pola secret terlihat pada response",
                    severity="high",
                    category="content",
                    description="Response memuat pola yang menyerupai token atau secret. Nilai lengkap disensor oleh tool.",
                    evidence=f"{label}: {_redact(match.group(0))}",
                    recommendation="Cabut secret yang terekspos, rotasi credential, dan pindahkan secret ke server-side storage.",
                    url=snapshot.final_url,
                )
            )


def _truncate(value: str, limit: int = 180) -> str:
    normalized = " ".join(value.split())
    if len(normalized) <= limit:
        return normalized
    return normalized[: limit - 3] + "..."


def _redact(value: str) -> str:
    if len(value) <= 12:
        return "[redacted]"
    return value[:6] + "...[redacted]..." + value[-4:]

