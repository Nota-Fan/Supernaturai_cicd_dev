import json
import os
from datetime import datetime
from http.server import HTTPServer, SimpleHTTPRequestHandler

PORT = 8090
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")

# Храним последний вердикт от CI/CD в памяти
LATEST_EVENT = {
    "id": 0,
    "status": "IDLE",
    "commit": "waiting...",
    "branch": "main",
    "timestamp": "Ожидание запуска пайплайна",
    "reasons": [],
    "warnings": []
}


class DashboardHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=STATIC_DIR, **kwargs)

    def do_GET(self):
        if self.path == "/api/status":
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(json.dumps(LATEST_EVENT, ensure_ascii=False).encode("utf-8"))
        else:
            if self.path == "/":
                self.path = "/index.html"
            super().do_GET()

    def do_POST(self):
        if self.path == "/api/event":
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length).decode("utf-8")
            data = json.loads(body) if body else {}

            LATEST_EVENT["id"] += 1
            LATEST_EVENT["status"] = data.get("status", "UNKNOWN").upper()
            LATEST_EVENT["commit"] = data.get("commit", "unknown")
            LATEST_EVENT["branch"] = data.get("branch", "unknown")
            LATEST_EVENT["timestamp"] = datetime.now().strftime("%H:%M:%S")
            LATEST_EVENT["reasons"] = data.get("reasons", [])
            LATEST_EVENT["warnings"] = data.get("warnings", [])

            print(f"[{LATEST_EVENT['timestamp']}] Получен вердикт CI/CD: {LATEST_EVENT['status']} ({LATEST_EVENT['commit']})")

            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(json.dumps({"ok": True, "event": LATEST_EVENT}, ensure_ascii=False).encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()


if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", PORT), DashboardHandler)
    print(f"🚀 DevSecOps Live Security Dashboard запущен: http://localhost:{PORT}")
    print("Нажми Ctrl+C для остановки.")
    server.serve_forever()
