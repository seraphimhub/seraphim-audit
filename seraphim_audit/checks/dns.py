from __future__ import annotations

import socket
from urllib.parse import urlparse

from seraphim_audit.models import Finding


def check_dns(url: str, timeout: float) -> tuple[list[str], list[Finding]]:
    hostname = urlparse(url).hostname
    if not hostname:
        return [], [
            Finding(
                id="dns.hostname.missing",
                title="Hostname tidak valid",
                severity="critical",
                category="dns",
                description="Target tidak memiliki hostname yang dapat di-resolve.",
                evidence=url,
                recommendation="Gunakan URL target yang lengkap dan valid.",
                url=url,
            )
        ]

    previous_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        records = socket.getaddrinfo(hostname, None)
    except OSError as exc:
        return [], [
            Finding(
                id="dns.resolve.failed",
                title="DNS tidak dapat di-resolve",
                severity="high",
                category="dns",
                description="Hostname target tidak menghasilkan alamat IP.",
                evidence=str(exc),
                recommendation="Pastikan DNS target benar dan dapat dijangkau dari jaringan auditor.",
                url=url,
            )
        ]
    finally:
        socket.setdefaulttimeout(previous_timeout)

    addresses = sorted({record[4][0] for record in records})
    findings = [
        Finding(
            id="dns.resolve.ok",
            title="DNS berhasil di-resolve",
            severity="info",
            category="dns",
            description="Hostname menghasilkan alamat IP yang dapat digunakan untuk koneksi.",
            evidence=", ".join(addresses),
            recommendation="Pantau perubahan DNS sebagai bagian dari inventaris aset.",
            url=url,
        )
    ]
    return addresses, findings

