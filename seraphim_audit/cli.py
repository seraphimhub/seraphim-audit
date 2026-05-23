from __future__ import annotations

import argparse
import sys
from pathlib import Path

from seraphim_audit import __app_name__, __author__, __version__
from seraphim_audit.auditor import run_audit
from seraphim_audit.report import render_report
from seraphim_audit.safety import TargetError, authorization_message


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=__app_name__,
        description="Authorized, non-destructive website security audit CLI.",
    )
    parser.add_argument("target", nargs="?", help="Target URL or hostname, e.g. https://example.com")
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm that you own the target or have written permission to test it.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "markdown"),
        default="text",
        help="Report format. Default: text.",
    )
    parser.add_argument("--output", "-o", help="Write report to file instead of stdout.")
    parser.add_argument("--max-pages", type=int, default=5, help="Maximum same-origin pages to crawl. Default: 5.")
    parser.add_argument("--timeout", type=float, default=8.0, help="Network timeout in seconds. Default: 8.")
    parser.add_argument("--delay", type=float, default=0.2, help="Delay between crawl requests in seconds. Default: 0.2.")
    parser.add_argument("--no-crawl", action="store_true", help="Audit only the first target page.")
    parser.add_argument(
        "--user-agent",
        default=None,
        help="Custom User-Agent. Default identifies Seraphim Audit as an authorized audit tool.",
    )
    parser.add_argument("--version", action="version", version=f"{__app_name__} {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.target:
        parser.print_help(sys.stderr)
        return 2

    if not args.authorized:
        print(authorization_message(), file=sys.stderr)
        return 2

    if args.max_pages < 1 or args.max_pages > 50:
        print("--max-pages harus berada di rentang 1 sampai 50.", file=sys.stderr)
        return 2
    if args.timeout <= 0 or args.timeout > 60:
        print("--timeout harus berada di rentang >0 sampai 60 detik.", file=sys.stderr)
        return 2
    if args.delay < 0 or args.delay > 10:
        print("--delay harus berada di rentang 0 sampai 10 detik.", file=sys.stderr)
        return 2

    try:
        result = run_audit(
            args.target,
            timeout=args.timeout,
            max_pages=args.max_pages,
            delay=args.delay,
            crawl_enabled=not args.no_crawl,
            user_agent=args.user_agent or "SeraphimAudit/1.0 (+authorized-security-audit)",
        )
    except TargetError as exc:
        print(f"Target error: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("Audit dibatalkan oleh pengguna.", file=sys.stderr)
        return 130

    rendered = render_report(result, args.format)
    if args.output:
        path = Path(args.output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return 0

