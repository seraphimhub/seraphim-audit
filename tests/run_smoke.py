from __future__ import annotations

import subprocess
import sys
import threading

from fixture_server import make_server


def main() -> int:
    server = make_server(0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    target = f"http://{host}:{port}/"
    print(f"$ python3 -m seraphim_audit {target} --authorized --max-pages 3 --delay 0 --timeout 3")
    try:
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "seraphim_audit",
                target,
                "--authorized",
                "--max-pages",
                "3",
                "--delay",
                "0",
                "--timeout",
                "3",
            ],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            check=False,
        )
        print(completed.stdout, end="")
        return completed.returncode
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())

