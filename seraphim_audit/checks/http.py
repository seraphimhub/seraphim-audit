from __future__ import annotations

import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from http.cookies import SimpleCookie
from typing import Iterable
from urllib.parse import urlparse

from seraphim_audit.models import Finding


DEFAULT_USER_AGENT = "SeraphimAudit/1.0 (+authorized-security-audit)"
MAX_BODY_BYTES = 1_000_000


@dataclass
class HttpSnapshot:
    requested_url: str
    final_url: str
    status: int | None
    headers: dict[str, str]
    raw_headers: list[tuple[str, str]]
    body: bytes
    elapsed_seconds: float
    error: str | None = None

    def header(self, name: str) -> str | None:
        return self.headers.get(name.lower())

    @property
    def content_type(self) -> str | None:
        return self.header("content-type")


def fetch_url(url: str, timeout: float, user_agent: str = DEFAULT_USER_AGENT) -> HttpSnapshot:
    request = urllib.request.Request(
        url,
        method="GET",
        headers={
            "User-Agent": user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        },
    )
    started = time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(MAX_BODY_BYTES)
            raw_headers = list(response.headers.items())
            return HttpSnapshot(
                requested_url=url,
                final_url=response.geturl(),
                status=response.getcode(),
                headers=_normalize_headers(raw_headers),
                raw_headers=raw_headers,
                body=body,
                elapsed_seconds=round(time.monotonic() - started, 3),
            )
    except urllib.error.HTTPError as exc:
        body = exc.read(MAX_BODY_BYTES)
        raw_headers = list(exc.headers.items()) if exc.headers else []
        return HttpSnapshot(
            requested_url=url,
            final_url=exc.geturl() or url,
            status=exc.code,
            headers=_normalize_headers(raw_headers),
            raw_headers=raw_headers,
            body=body,
            elapsed_seconds=round(time.monotonic() - started, 3),
            error=f"HTTP {exc.code}",
        )
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return HttpSnapshot(
            requested_url=url,
            final_url=url,
            status=None,
            headers={},
            raw_headers=[],
            body=b"",
            elapsed_seconds=round(time.monotonic() - started, 3),
            error=str(exc),
        )


def check_http_headers(snapshot: HttpSnapshot) -> list[Finding]:
    findings: list[Finding] = []
    url = snapshot.final_url
    scheme = urlparse(url).scheme

    if snapshot.error and snapshot.status is None:
        return [
            Finding(
                id="http.request.failed",
                title="HTTP request gagal",
                severity="high",
                category="http",
                description="Auditor tidak dapat mengambil halaman target.",
                evidence=snapshot.error,
                recommendation="Periksa konektivitas, firewall, DNS, dan konfigurasi TLS target.",
                url=snapshot.requested_url,
            )
        ]

    findings.append(
        Finding(
            id="http.response.observed",
            title="HTTP response diterima",
            severity="info",
            category="http",
            description="Target mengembalikan response HTTP yang dapat dianalisis.",
            evidence=f"status={snapshot.status}, final_url={snapshot.final_url}, elapsed={snapshot.elapsed_seconds}s",
            recommendation="Gunakan status ini sebagai baseline monitoring.",
            url=snapshot.final_url,
        )
    )

    if urlparse(snapshot.requested_url).scheme == "http" and urlparse(snapshot.final_url).scheme != "https":
        findings.append(
            Finding(
                id="http.no_https_redirect",
                title="HTTP tidak dialihkan ke HTTPS",
                severity="high",
                category="transport",
                description="Permintaan HTTP tetap berada di kanal plaintext.",
                evidence=f"{snapshot.requested_url} -> {snapshot.final_url}",
                recommendation="Alihkan seluruh HTTP ke HTTPS dengan status 301/308.",
                url=snapshot.requested_url,
                references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"],
            )
        )

    if scheme == "https":
        _check_hsts(snapshot, findings)
    _check_required_headers(snapshot, findings)
    _check_cors(snapshot, findings)
    _check_cookie_flags(snapshot, findings)
    _check_disclosure_headers(snapshot, findings)
    return findings


def _normalize_headers(raw_headers: Iterable[tuple[str, str]]) -> dict[str, str]:
    normalized: dict[str, str] = {}
    for key, value in raw_headers:
        lowered = key.lower()
        if lowered in normalized:
            normalized[lowered] = normalized[lowered] + ", " + value
        else:
            normalized[lowered] = value
    return normalized


def _check_required_headers(snapshot: HttpSnapshot, findings: list[Finding]) -> None:
    checks = [
        (
            "content-security-policy",
            "headers.csp.missing",
            "Content-Security-Policy belum terlihat",
            "medium",
            "Header CSP membantu membatasi sumber script, style, frame, dan resource lain.",
            "Tambahkan Content-Security-Policy yang sesuai dengan aplikasi.",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP",
        ),
        (
            "x-content-type-options",
            "headers.nosniff.missing",
            "X-Content-Type-Options belum terlihat",
            "low",
            "Browser dapat melakukan MIME sniffing ketika header nosniff tidak ada.",
            "Tambahkan X-Content-Type-Options: nosniff.",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options",
        ),
        (
            "referrer-policy",
            "headers.referrer_policy.missing",
            "Referrer-Policy belum terlihat",
            "low",
            "URL sensitif dapat terbawa melalui header Referer ke origin lain.",
            "Tambahkan Referrer-Policy, misalnya strict-origin-when-cross-origin.",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy",
        ),
        (
            "permissions-policy",
            "headers.permissions_policy.missing",
            "Permissions-Policy belum terlihat",
            "low",
            "Fitur browser seperti camera, microphone, geolocation, atau fullscreen belum dibatasi eksplisit.",
            "Tambahkan Permissions-Policy sesuai kebutuhan fitur aplikasi.",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy",
        ),
    ]

    for header, finding_id, title, severity, description, recommendation, reference in checks:
        if not snapshot.header(header):
            findings.append(
                Finding(
                    id=finding_id,
                    title=title,
                    severity=severity,
                    category="headers",
                    description=description,
                    evidence=f"Header {header} tidak ditemukan.",
                    recommendation=recommendation,
                    url=snapshot.final_url,
                    references=[reference],
                )
            )

    x_frame_options = snapshot.header("x-frame-options")
    csp = snapshot.header("content-security-policy") or ""
    if not x_frame_options and "frame-ancestors" not in csp.lower():
        findings.append(
            Finding(
                id="headers.clickjacking.missing",
                title="Proteksi clickjacking belum terlihat",
                severity="medium",
                category="headers",
                description="Tidak ada X-Frame-Options atau directive CSP frame-ancestors.",
                evidence="X-Frame-Options dan CSP frame-ancestors tidak ditemukan.",
                recommendation="Tambahkan frame-ancestors pada CSP atau X-Frame-Options untuk halaman lama.",
                url=snapshot.final_url,
                references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options"],
            )
        )

    if csp and ("'unsafe-inline'" in csp or "unsafe-eval" in csp):
        findings.append(
            Finding(
                id="headers.csp.unsafe",
                title="CSP mengizinkan pola berisiko",
                severity="medium",
                category="headers",
                description="CSP yang memuat unsafe-inline atau unsafe-eval mengurangi proteksi XSS.",
                evidence=_truncate(csp),
                recommendation="Kurangi unsafe-inline/unsafe-eval dengan nonce, hash, atau refactor script.",
                url=snapshot.final_url,
                references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"],
            )
        )


def _check_hsts(snapshot: HttpSnapshot, findings: list[Finding]) -> None:
    hsts = snapshot.header("strict-transport-security")
    if not hsts:
        findings.append(
            Finding(
                id="headers.hsts.missing",
                title="HSTS belum terlihat",
                severity="medium",
                category="headers",
                description="HTTPS belum dipaksa oleh browser untuk kunjungan berikutnya.",
                evidence="Strict-Transport-Security tidak ditemukan.",
                recommendation="Tambahkan Strict-Transport-Security dengan max-age yang memadai.",
                url=snapshot.final_url,
                references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"],
            )
        )
        return

    lowered = hsts.lower()
    max_age = None
    for directive in lowered.split(";"):
        directive = directive.strip()
        if directive.startswith("max-age="):
            try:
                max_age = int(directive.split("=", 1)[1])
            except ValueError:
                max_age = None
    if max_age is None or max_age < 15_552_000:
        findings.append(
            Finding(
                id="headers.hsts.weak",
                title="HSTS max-age rendah",
                severity="low",
                category="headers",
                description="HSTS ada, tetapi durasi kebijakannya belum kuat.",
                evidence=_truncate(hsts),
                recommendation="Gunakan max-age minimal 15552000 detik setelah yakin HTTPS stabil.",
                url=snapshot.final_url,
                references=["https://hstspreload.org/"],
            )
        )


def _check_cors(snapshot: HttpSnapshot, findings: list[Finding]) -> None:
    acao = snapshot.header("access-control-allow-origin")
    acac = snapshot.header("access-control-allow-credentials")
    if not acao:
        return
    if acao.strip() == "*" and acac and acac.strip().lower() == "true":
        findings.append(
            Finding(
                id="headers.cors.credentials_wildcard",
                title="CORS wildcard dengan credentials",
                severity="high",
                category="headers",
                description="Kombinasi wildcard origin dan credentials dapat membuka akses lintas origin yang berbahaya.",
                evidence=f"Access-Control-Allow-Origin={acao}; Access-Control-Allow-Credentials={acac}",
                recommendation="Gunakan allowlist origin eksplisit dan hindari credentials bila tidak diperlukan.",
                url=snapshot.final_url,
                references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"],
            )
        )
    elif acao.strip() == "*":
        findings.append(
            Finding(
                id="headers.cors.wildcard",
                title="CORS wildcard terlihat",
                severity="low",
                category="headers",
                description="Semua origin diizinkan membaca response yang terkena kebijakan CORS.",
                evidence=f"Access-Control-Allow-Origin={acao}",
                recommendation="Batasi CORS ke origin yang benar-benar membutuhkan akses.",
                url=snapshot.final_url,
                references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"],
            )
        )


def _check_cookie_flags(snapshot: HttpSnapshot, findings: list[Finding]) -> None:
    set_cookie_headers = [value for key, value in snapshot.raw_headers if key.lower() == "set-cookie"]
    for header in set_cookie_headers:
        cookie = SimpleCookie()
        try:
            cookie.load(header)
        except Exception:
            continue
        for name, morsel in cookie.items():
            missing = []
            if not morsel["httponly"]:
                missing.append("HttpOnly")
            if urlparse(snapshot.final_url).scheme == "https" and not morsel["secure"]:
                missing.append("Secure")
            if not morsel["samesite"]:
                missing.append("SameSite")
            if missing:
                findings.append(
                    Finding(
                        id="cookies.flags.missing",
                        title="Cookie tanpa flag proteksi lengkap",
                        severity="medium" if "Secure" in missing or "HttpOnly" in missing else "low",
                        category="cookies",
                        description="Cookie sesi atau state sebaiknya memiliki flag proteksi yang sesuai.",
                        evidence=f"{name}: missing {', '.join(missing)}",
                        recommendation="Tambahkan Secure, HttpOnly, dan SameSite sesuai konteks cookie.",
                        url=snapshot.final_url,
                        references=["https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies"],
                    )
                )


def _check_disclosure_headers(snapshot: HttpSnapshot, findings: list[Finding]) -> None:
    for header in ("server", "x-powered-by", "x-aspnet-version", "x-runtime"):
        value = snapshot.header(header)
        if value:
            findings.append(
                Finding(
                    id=f"headers.disclosure.{header}",
                    title=f"Header disclosure terlihat: {header}",
                    severity="info",
                    category="headers",
                    description="Header response mengungkap detail platform atau runtime.",
                    evidence=f"{header}: {_truncate(value)}",
                    recommendation="Minimalkan banner/version disclosure bila tidak dibutuhkan operasional.",
                    url=snapshot.final_url,
                )
            )


def _truncate(value: str, limit: int = 180) -> str:
    normalized = " ".join(value.split())
    if len(normalized) <= limit:
        return normalized
    return normalized[: limit - 3] + "..."

