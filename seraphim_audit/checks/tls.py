from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

from seraphim_audit.models import Finding


def check_tls(url: str, timeout: float) -> tuple[dict[str, str], list[Finding]]:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        return {}, [
            Finding(
                id="tls.not_used",
                title="HTTPS tidak digunakan",
                severity="high",
                category="tls",
                description="Target menggunakan HTTP plaintext.",
                evidence=url,
                recommendation="Gunakan HTTPS untuk seluruh halaman dan resource.",
                url=url,
                references=["https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security"],
            )
        ]

    hostname = parsed.hostname
    if not hostname:
        return {}, []
    port = parsed.port or 443
    context = ssl.create_default_context()
    metadata: dict[str, str] = {}
    findings: list[Finding] = []

    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as secure_sock:
                cert = secure_sock.getpeercert()
                metadata["tls_version"] = secure_sock.version() or "unknown"
                cipher = secure_sock.cipher()
                if cipher:
                    metadata["cipher"] = " / ".join(str(item) for item in cipher)
                _certificate_findings(url, hostname, cert, findings)
                if metadata.get("tls_version") in {"TLSv1", "TLSv1.1"}:
                    findings.append(
                        Finding(
                            id="tls.legacy_protocol",
                            title="TLS protocol lama terdeteksi",
                            severity="high",
                            category="tls",
                            description="TLS 1.0/1.1 sudah tidak direkomendasikan.",
                            evidence=metadata["tls_version"],
                            recommendation="Nonaktifkan TLS lama dan gunakan TLS 1.2/1.3.",
                            url=url,
                        )
                    )
                findings.append(
                    Finding(
                        id="tls.handshake.ok",
                        title="TLS handshake berhasil",
                        severity="info",
                        category="tls",
                        description="Koneksi TLS dapat divalidasi oleh trust store sistem.",
                        evidence=f"{metadata.get('tls_version', 'unknown')} {metadata.get('cipher', '')}".strip(),
                        recommendation="Pantau masa berlaku sertifikat dan konfigurasi cipher secara berkala.",
                        url=url,
                    )
                )
    except ssl.SSLCertVerificationError as exc:
        findings.append(
            Finding(
                id="tls.certificate.invalid",
                title="Sertifikat TLS tidak valid",
                severity="high",
                category="tls",
                description="Sertifikat tidak dapat divalidasi oleh trust store sistem.",
                evidence=str(exc),
                recommendation="Perbaiki chain, hostname, atau masa berlaku sertifikat.",
                url=url,
            )
        )
    except (ssl.SSLError, OSError, TimeoutError) as exc:
        findings.append(
            Finding(
                id="tls.handshake.failed",
                title="TLS handshake gagal",
                severity="high",
                category="tls",
                description="Auditor tidak dapat membuat koneksi TLS yang valid.",
                evidence=str(exc),
                recommendation="Periksa konfigurasi TLS, firewall, SNI, dan ketersediaan target.",
                url=url,
            )
        )
    return metadata, findings


def _certificate_findings(url: str, hostname: str, cert: dict[str, object], findings: list[Finding]) -> None:
    not_after = cert.get("notAfter")
    if isinstance(not_after, str):
        expires_at = datetime.fromtimestamp(ssl.cert_time_to_seconds(not_after), tz=timezone.utc)
        days_left = (expires_at - datetime.now(timezone.utc)).days
        if days_left < 0:
            severity = "high"
            title = "Sertifikat TLS sudah kedaluwarsa"
        elif days_left <= 7:
            severity = "high"
            title = "Sertifikat TLS hampir kedaluwarsa"
        elif days_left <= 30:
            severity = "medium"
            title = "Sertifikat TLS perlu diperpanjang segera"
        else:
            severity = "info"
            title = "Masa berlaku sertifikat TLS sehat"
        findings.append(
            Finding(
                id="tls.certificate.expiry",
                title=title,
                severity=severity,
                category="tls",
                description="Masa berlaku sertifikat diperiksa dari field notAfter.",
                evidence=f"expires_at={expires_at.isoformat()}, days_left={days_left}",
                recommendation="Rotasi sertifikat sebelum kedaluwarsa dan otomatisasi renewal.",
                url=url,
            )
        )

    try:
        ssl.match_hostname(cert, hostname)
    except Exception as exc:
        findings.append(
            Finding(
                id="tls.hostname.mismatch",
                title="Hostname tidak cocok dengan sertifikat",
                severity="high",
                category="tls",
                description="Common Name atau Subject Alternative Name sertifikat tidak cocok dengan hostname target.",
                evidence=str(exc),
                recommendation="Gunakan sertifikat dengan SAN yang mencakup hostname target.",
                url=url,
            )
        )

