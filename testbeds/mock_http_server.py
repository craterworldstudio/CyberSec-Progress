#!/usr/bin/env python3
"""
Mock Server for testing security scanners like HeadCheckQuick.
Provides realistic HTTP response headers, exposed sensitive files, and simulated endpoints.
"""

import argparse
import sys
from http.server import HTTPServer, BaseHTTPRequestHandler
import json

HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>NovaCorp Cloud Portal</title>
    <style>
        :root {
            --primary: #2563eb;
            --bg: #0f172a;
            --surface: #1e293b;
            --text: #f8fafc;
            --muted: #94a3b8;
            --accent: #38bdf8;
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background-color: var(--bg);
            color: var(--text);
            line-height: 1.6;
        }
        header {
            background-color: var(--surface);
            padding: 1.25rem 2rem;
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid #334155;
        }
        .logo { font-size: 1.4rem; font-weight: 700; color: var(--accent); }
        nav a { color: var(--muted); text-decoration: none; margin-left: 1.5rem; transition: color 0.2s; }
        nav a:hover { color: var(--text); }
        .hero {
            max-width: 900px;
            margin: 4rem auto;
            text-align: center;
            padding: 0 1.5rem;
        }
        .hero h1 { font-size: 2.75rem; margin-bottom: 1rem; color: #fff; }
        .hero p { font-size: 1.2rem; color: var(--muted); margin-bottom: 2rem; }
        .badge {
            display: inline-block;
            background: rgba(37, 99, 235, 0.2);
            color: var(--accent);
            padding: 0.3rem 0.8rem;
            border-radius: 999px;
            font-size: 0.85rem;
            margin-bottom: 1rem;
            border: 1px solid rgba(56, 189, 248, 0.3);
        }
        .card-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 1.5rem;
            margin-top: 3rem;
            text-align: left;
        }
        .card {
            background: var(--surface);
            padding: 1.5rem;
            border-radius: 8px;
            border: 1px solid #334155;
        }
        .card h3 { color: var(--accent); margin-bottom: 0.5rem; }
        .card p { color: var(--muted); font-size: 0.95rem; }
        footer {
            margin-top: 5rem;
            text-align: center;
            color: var(--muted);
            font-size: 0.85rem;
            padding: 2rem;
            border-top: 1px solid #334155;
        }
    </style>
</head>
<body>
    <header>
        <div class="logo">&lt;NovaCorp /&gt;</div>
        <nav>
            <a href="/">Home</a>
            <a href="/docs">Docs</a>
            <a href="/status">Status</a>
            <a href="/login">Login</a>
        </nav>
    </header>
    <main class="hero">
        <span class="badge">Enterprise Cloud v2.4</span>
        <h1>Secure Infrastructure & API Platform</h1>
        <p>Enterprise-grade telemetry, automated deployment pipelines, and microservices gateway.</p>
        <div class="card-grid">
            <div class="card">
                <h3>Global Edge</h3>
                <p>Ultra-low latency content delivery spanning 40+ regions worldwide.</p>
            </div>
            <div class="card">
                <h3>Telemetry API</h3>
                <p>Real-time metrics, tracing, and log aggregation for high-scale apps.</p>
            </div>
            <div class="card">
                <h3>Zero Trust</h3>
                <p>Identity-aware perimeter authentication with hardware token support.</p>
            </div>
        </div>
    </main>
    <footer>
        &copy; 2026 NovaCorp Global Systems Inc. All rights reserved.
    </footer>
</body>
</html>
"""

# Common mock sensitive files/paths and simulated contents
MOCK_PATHS = {
    "/": {
        "content_type": "text/html; charset=utf-8",
        "body": HTML_PAGE.encode("utf-8"),
        "status": 200,
    },
    "/.env": {
        "content_type": "text/plain",
        "body": b"APP_NAME=NovaCorpPortal\nAPP_ENV=production\nAPP_DEBUG=false\nAPP_KEY=base64:FakeTestSecretKey48281928472910=\nDB_CONNECTION=mysql\nDB_HOST=127.0.0.1\nDB_PORT=3306\nDB_DATABASE=novacorp_prod\nDB_USERNAME=root\nDB_PASSWORD=SuperSecretPass123!\n",
        "status": 200,
    },
    "/.git/HEAD": {
        "content_type": "text/plain",
        "body": b"ref: refs/heads/main\n",
        "status": 200,
    },
    "/.git/config": {
        "content_type": "text/plain",
        "body": b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n\turl = git@github.com:novacorp/internal-portal.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n",
        "status": 200,
    },
    "/config.php": {
        "content_type": "text/plain",
        "body": b"<?php\ndefine('DB_SERVER', 'localhost');\ndefine('DB_USERNAME', 'novadev');\ndefine('DB_PASSWORD', 'db_secret_pass_2026');\ndefine('DB_NAME', 'novacorp');\n",
        "status": 200,
    },
    "/robots.txt": {
        "content_type": "text/plain",
        "body": b"User-agent: *\nDisallow: /admin\nDisallow: /api/v1/private\nDisallow: /backup\nDisallow: /internal\n",
        "status": 200,
    },
    "/admin": {
        "content_type": "text/html; charset=utf-8",
        "body": b"<h1>Admin Portal</h1><p>Restricted access area.</p>",
        "status": 200,
    },
    "/login": {
        "content_type": "text/html; charset=utf-8",
        "body": b"<h1>Login Page</h1><form><input type='text' placeholder='username'/><input type='password'/><button>Sign In</button></form>",
        "status": 200,
    },
    "/api/v1": {
        "content_type": "application/json",
        "body": json.dumps({"status": "active", "version": "1.0.4", "endpoints": ["/telemetry", "/users"]}).encode("utf-8"),
        "status": 200,
    },
    "/health": {
        "content_type": "application/json",
        "body": json.dumps({"status": "UP", "uptime": 3600}).encode("utf-8"),
        "status": 200,
    },
    "/backup": {
        "content_type": "text/plain",
        "body": b"backup_novacorp_20261129.sql.gz (14.2 MB)\n",
        "status": 200,
    },
    "/internal": {
        "content_type": "text/plain",
        "body": b"Forbidden: Internal network access only.",
        "status": 403,
    },
}


class MockVulnerableHandler(BaseHTTPRequestHandler):
    """
    HTTP handler configured with simulated server headers:
    - Vulnerability/Information leak headers (Server, X-Powered-By)
    - Realistic security headers (some present, some deliberately missing)
    """

    def send_simulated_headers(self, content_type: str, status_code: int = 200):
        self.send_response(status_code)
        self.send_header("Content-Type", content_type)

        # Information disclosure headers (vulnHeaders in HeadCheckQuick)
        self.send_header("Server", "Apache/2.4.52 (Ubuntu)")
        self.send_header("X-Powered-By", "PHP/8.1.2")

        # Security headers (secHeaders in HeadCheckQuick)
        # We intentionally include some and omit others so HeadCheckQuick can demonstrate both detections!
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        # Deliberately missing:
        # - Strict-Transport-Security (HSTS)
        # - Content-Security-Policy (CSP)

        self.end_headers()

    def get_route(self):
        # Normalize route path (e.g., strip query params, handle trailing slash)
        path = self.path.split("?")[0]
        if path != "/" and path.endswith("/"):
            path = path[:-1]
        return path

    def do_HEAD(self):
        route = self.get_route()
        if route in MOCK_PATHS:
            item = MOCK_PATHS[route]
            self.send_simulated_headers(item["content_type"], item["status"])
        else:
            self.send_simulated_headers("text/plain", 404)

    def do_GET(self):
        route = self.get_route()
        if route in MOCK_PATHS:
            item = MOCK_PATHS[route]
            self.send_simulated_headers(item["content_type"], item["status"])
            self.wfile.write(item["body"])
        else:
            self.send_simulated_headers("text/plain", 404)
            self.wfile.write(b"404 Not Found: The requested resource does not exist on this server.")

    def log_message(self, format, *args):
        # Custom clean logging format
        sys.stderr.write(f"[{self.log_date_time_string()}] {self.address_string()} - {format % args}\n")


def run(host: str = "0.0.0.0", port: int = 8080):
    server_address = (host, port)
    httpd = HTTPServer(server_address, MockVulnerableHandler)
    print("=" * 60)
    print(f"🚀 Mock Test Server running at http://{host}:{port}/")
    print(f"   Listening on: http://127.0.0.1:{port}/")
    print("   Press Ctrl+C to stop the server.")
    print("=" * 60)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] Stopping server...")
        httpd.server_close()
        print("[+] Server stopped.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run mock vulnerable test server for HeadCheckQuick")
    parser.add_argument("--host", default="0.0.0.0", help="Host interface (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=8080, help="Port to listen on (default: 8080)")
    args = parser.parse_args()
    run(args.host, args.port)
