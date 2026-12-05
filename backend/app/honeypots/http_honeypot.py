import socket
import urllib.parse
from typing import Tuple
from app.honeypots.base import BaseHoneypot
from app.config import settings
from app.database import SessionLocal
from app.adaptive_engine.engine import adaptive_engine

HTML_LOGIN_PAGE = """<!DOCTYPE html>
<html>
<head>
    <title>NetGateway AX-3000 Web Management</title>
    <style>
        body { font-family: sans-serif; background: #0f172a; color: #f8fafc; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }
        .card { background: #1e293b; padding: 2rem; border-radius: 8px; border: 1px solid #334155; width: 340px; }
        h2 { margin-top: 0; color: #38bdf8; font-size: 1.25rem; }
        input { width: 100%; padding: 0.5rem; margin: 0.5rem 0 1rem 0; box-sizing: border-box; background: #0f172a; border: 1px solid #475569; color: #fff; border-radius: 4px; }
        button { width: 100%; padding: 0.6rem; background: #0284c7; color: white; border: none; border-radius: 4px; font-weight: bold; cursor: pointer; }
        button:hover { background: #0369a1; }
        .footer { font-size: 0.75rem; color: #64748b; margin-top: 1rem; text-align: center; }
    </style>
</head>
<body>
    <div class="card">
        <h2>Router Gateway Admin</h2>
        <form action="/login" method="POST">
            <label>Username</label>
            <input type="text" name="username" placeholder="admin" required autofocus />
            <label>Password</label>
            <input type="password" name="password" placeholder="••••••••" required />
            <button type="submit">Sign In</button>
        </form>
        <div class="footer">Firmware v3.14.8-build2023 &copy; NetGateway Corp.</div>
    </div>
</body>
</html>"""

class HTTPHoneypot(BaseHoneypot):
    def __init__(self, port: int = settings.HONEYPOT_HTTP_PORT):
        super().__init__(name="HTTP Honeypot", service_type="http", port=port)

    def handle_client(self, client_sock: socket.socket, client_addr: Tuple[str, int]):
        source_ip, source_port = client_addr
        client_sock.settimeout(15.0)

        try:
            req_data = client_sock.recv(4096)
        except Exception:
            return

        if not req_data:
            return

        req_text = req_data.decode("utf-8", errors="ignore")
        lines = req_text.split("\r\n")
        if not lines or not lines[0]:
            return

        req_line = lines[0].split(" ")
        if len(req_line) < 2:
            return

        method = req_line[0]
        full_path = req_line[1]

        parsed = urllib.parse.urlparse(full_path)
        path = parsed.path
        query = parsed.query

        # Extract body if POST
        body = ""
        if "\r\n\r\n" in req_text:
            body = req_text.split("\r\n\r\n", 1)[1]

        # Check adaptive profile
        db = SessionLocal()
        profile_data = adaptive_engine.get_profile(db, self.name)
        db.close()
        level = profile_data.get("profile_level", "Basic")

        # Extract credentials if login attempt
        requested_user = None
        requested_pass = None
        if "username=" in body and "password=" in body:
            params = urllib.parse.parse_qs(body)
            requested_user = params.get("username", [None])[0]
            requested_pass = params.get("password", [None])[0]

        # Record event
        raw_combined = f"{method} {full_path}\n{body}"[:500]
        self.record_attack_event(
            source_ip=source_ip,
            source_port=source_port,
            event_type="HTTP_PROBE" if not requested_user else "AUTH_FAILED",
            protocol="HTTP/1.1",
            requested_username=requested_user,
            raw_password=requested_pass,
            raw_payload=raw_combined,
            command_executed=f"{method} {path}"
        )

        # Generate response based on route and profile
        server_header = profile_data.get("emulated_os", "Apache/2.4.52 (Ubuntu)")

        if path in ["/", "/index.html"]:
            resp_body = HTML_LOGIN_PAGE
            resp = f"HTTP/1.1 200 OK\r\nServer: {server_header}\r\nContent-Type: text/html\r\nContent-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n{resp_body}"
        elif path == "/login" and method == "POST":
            resp_body = "<html><body><h3>401 Unauthorized</h3><p>Invalid administrative credentials.</p></body></html>"
            resp = f"HTTP/1.1 401 Unauthorized\r\nServer: {server_header}\r\nContent-Type: text/html\r\nContent-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n{resp_body}"
        elif path in ["/.env", "/.env.production"]:
            if level in ["Intermediate", "Advanced"]:
                resp_body = "APP_ENV=production\nDB_CONNECTION=pgsql\nDB_HOST=10.0.1.20\nDB_PASSWORD=canary_vault_super_key_x81\nAWS_SECRET_KEY=AKIA_CANARY_SECRET_772"
                resp = f"HTTP/1.1 200 OK\r\nServer: {server_header}\r\nContent-Type: text/plain\r\nContent-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n{resp_body}"
            else:
                resp = f"HTTP/1.1 404 Not Found\r\nServer: {server_header}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        elif path == "/.git/config":
            if level in ["Intermediate", "Advanced"]:
                resp_body = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote \"origin\"]\n\turl = https://github.com/internal-corp/core-infra.git"
                resp = f"HTTP/1.1 200 OK\r\nServer: {server_header}\r\nContent-Type: text/plain\r\nContent-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n{resp_body}"
            else:
                resp = f"HTTP/1.1 404 Not Found\r\nServer: {server_header}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        elif path in ["/api/v1/system/status", "/api/v2/internal/config"]:
            resp_body = '{"status": "online", "uptime_seconds": 3628800, "firmware": "3.14.8", "cpu_usage": "14%", "active_interfaces": ["eth0", "wlan0"]}'
            resp = f"HTTP/1.1 200 OK\r\nServer: {server_header}\r\nContent-Type: application/json\r\nContent-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n{resp_body}"
        elif any(admin_path in path for admin_path in ["/phpmyadmin", "/wp-login.php", "/admin", "/shell"]):
            resp_body = HTML_LOGIN_PAGE.replace("Router Gateway Admin", f"Simulated Console: {path}")
            resp = f"HTTP/1.1 200 OK\r\nServer: {server_header}\r\nContent-Type: text/html\r\nContent-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n{resp_body}"
        else:
            resp_body = "<html><body><h1>404 Not Found</h1></body></html>"
            resp = f"HTTP/1.1 404 Not Found\r\nServer: {server_header}\r\nContent-Type: text/html\r\nContent-Length: {len(resp_body)}\r\nConnection: close\r\n\r\n{resp_body}"

        client_sock.sendall(resp.encode("utf-8"))
