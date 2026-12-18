"""Low-interaction defensive honeypot for systems owned or administered by you.

It records connection metadata for requests to decoy routes only. It does not
collect request bodies, credentials, files, camera/microphone data, or attempt
to access or control a visitor's device.
"""
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
from urllib.parse import urlsplit


DECOY_ROUTES = frozenset({"/admin", "/login", "/api/private", "/.env", "/wp-admin"})


class Honeypot:
    def __init__(self, log_path=".aegis/honeypot.jsonl"):
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, remote_ip, method, path, user_agent=""):
        """Record minimal metadata for a hit on a configured decoy route."""
        try:
            address = str(ipaddress.ip_address(remote_ip))
        except ValueError:
            address = "invalid"
        route = urlsplit(path).path[:200]
        if route not in DECOY_ROUTES:
            return False
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "source_ip": address,
            "method": str(method)[:12],
            "route": route,
            "user_agent": str(user_agent)[:300],
        }
        with self.log_path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(event, sort_keys=True) + "\n")
        return True


def make_handler(honeypot):
    class Handler(BaseHTTPRequestHandler):
        server_version = "AEGIS-Decoy"
        sys_version = ""

        def _respond(self):
            honeypot.record(
                self.client_address[0],
                self.command,
                self.path,
                self.headers.get("User-Agent", ""),
            )
            payload = b'{"status":"not_found"}'
            self.send_response(404)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)
            self.close_connection = True

        do_GET = _respond
        do_POST = _respond
        do_PUT = _respond
        do_DELETE = _respond
        do_PATCH = _respond

        def log_message(self, format, *args):
            # Avoid duplicating request data in stderr logs.
            return

    return Handler


def serve(host="127.0.0.1", port=8081, log_path=".aegis/honeypot.jsonl"):
    """Run the decoy listener. Public binding must be an explicit operator choice."""
    honeypot = Honeypot(log_path)
    server = ThreadingHTTPServer((host, int(port)), make_handler(honeypot))
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Run the AEGIS defensive decoy listener.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: localhost only)")
    parser.add_argument("--port", type=int, default=8081)
    parser.add_argument("--log", default=".aegis/honeypot.jsonl")
    args = parser.parse_args()
    serve(args.host, args.port, args.log)
