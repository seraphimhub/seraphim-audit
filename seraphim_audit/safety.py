from __future__ import annotations

from urllib.parse import urlparse, urlunparse


class TargetError(ValueError):
    """Raised when a target URL cannot be audited safely."""


def normalize_target(target: str) -> str:
    value = target.strip()
    if not value:
        raise TargetError("Target kosong.")

    if "://" not in value:
        value = "https://" + value

    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"}:
        raise TargetError("Skema target harus http atau https.")
    if not parsed.netloc:
        raise TargetError("Target harus berisi hostname yang valid.")

    path = parsed.path or "/"
    return urlunparse((parsed.scheme, parsed.netloc, path, "", parsed.query, ""))


def authorization_message() -> str:
    return (
        "Seraphim Audit hanya boleh digunakan pada aset yang Anda miliki atau "
        "punya izin tertulis untuk diuji. Jalankan ulang dengan --authorized "
        "untuk menyatakan izin tersebut."
    )

