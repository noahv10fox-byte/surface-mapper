"""Ciberespai desktop launcher: starts the local panel and opens the browser."""

from __future__ import annotations

import os
import socket
import threading
import webbrowser

HOST = "127.0.0.1"
DEFAULT_PORT = 8765


def _free_port(start: int) -> int:
    for port in range(start, start + 50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((HOST, port))
                return port
            except OSError:
                continue
    return start


def main() -> None:
    import uvicorn

    from surface_mapper.web.app import app

    port = _free_port(DEFAULT_PORT)
    url = f"http://{HOST}:{port}"
    if os.environ.get("CIBERESPAI_NO_BROWSER") != "1":
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    print("=" * 58)
    print("  Ciberespai - OSINT panel")
    print(f"  Open: {url}")
    print("  Close this window to stop the panel.")
    print("=" * 58)
    uvicorn.run(app, host=HOST, port=port, log_level="warning")


if __name__ == "__main__":
    main()
