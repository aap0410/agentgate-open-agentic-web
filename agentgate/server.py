"""CORS-enabled static HTTP server for AgentGate Open Agentic Web site."""

from __future__ import annotations

import argparse
import functools
import http.server
import mimetypes
from pathlib import Path


mimetypes.add_type("application/javascript", ".js")
mimetypes.add_type("application/javascript", ".mjs")
mimetypes.add_type("application/json", ".json")


class CorsStaticHandler(http.server.SimpleHTTPRequestHandler):
    """Serves static Open Agentic Web files with CORS headers required by spec."""

    def end_headers(self) -> None:
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        return


def create_server(root_dir: Path, host: str = "127.0.0.1", port: int = 8765) -> http.server.ThreadingHTTPServer:
    handler = functools.partial(CorsStaticHandler, directory=str(root_dir))
    return http.server.ThreadingHTTPServer((host, port), handler)


def main() -> None:
    parser = argparse.ArgumentParser(description="Serve AgentGate with Open Agentic Web CORS headers.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    httpd = create_server(root, host=args.host, port=args.port)
    print(f"AgentGate serving {root} on http://{httpd.server_address[0]}:{httpd.server_address[1]}/")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        httpd.shutdown()


if __name__ == "__main__":
    main()
