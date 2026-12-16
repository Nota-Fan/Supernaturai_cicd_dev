import json
import os
import time
from datetime import datetime
from http.server import HTTPServer, SimpleHTTPRequestHandler

PORT = 8090
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")

STAGES_TEMPLATE = [
    {"id": 1, "name": "1. Lint & Test", "status": "pending", "start_ts": None, "duration": None},
    {"id": 2, "name": "2. Build & SBOM", "status": "pending", "start_ts": None, "duration": None},
    {"id": 3, "name": "3. Trivy Scan", "status": "pending", "start_ts": None, "duration": None},
    {"id": 4, "name": "4. OPA Policy Gate", "status": "pending", "start_ts": None, "duration": None},
    {"id": 5, "name": "5. Deploy Stand", "status": "pending", "start_ts": None, "duration": None},
]

LATEST_EVENT = {
    "event_seq": 0,
    "sound_trigger": None,
    "status": "IDLE",
    "commit": "waiting...",
    "branch": "main",
    "timestamp": "Ожидание запуска пайплайна",
    "pipeline_start_ts": None,
    "pipeline_end_ts": None,
    "stages": json.loads(json.dumps(STAGES_TEMPLATE)),
    "reasons": [],
    "warnings": [],
}

def reset_pipeline(branch, commit, now_ts):
    LATEST_EVENT["status"] = "RUNNING"
    LATEST_EVENT["branch"] = branch
    LATEST_EVENT["commit"] = commit
    LATEST_EVENT["pipeline_start_ts"] = now_ts
    LATEST_EVENT["pipeline_end_ts"] = None
    LATEST_EVENT["reasons"] = []
    LATEST_EVENT["warnings"] = []
    LATEST_EVENT["stages"] = json.loads(json.dumps(STAGES_TEMPLATE))

def finish_previous_stages(up_to_id, now_ts, final_status="passed"):
    for st in LATEST_EVENT["stages"]:
        if st["id"] < up_to_id and st["status"] == "running":
            st["status"] = final_status
            if st["start_ts"]:
                st["duration"] = round(now_ts - st["start_ts"], 1)

class DashboardHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=STATIC_DIR, **kwargs)

    def log_message(self, format, *args):
        pass  # Не засоряем консоль частыми GET /api/status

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

            now_ts = time.time()
            LATEST_EVENT["event_seq"] += 1
            LATEST_EVENT["timestamp"] = datetime.now().strftime("%H:%M:%S")
            branch = data.get("branch", LATEST_EVENT["branch"])
            commit = data.get("commit", LATEST_EVENT["commit"])
            stage_id = data.get("stage")
            status = data.get("status", "RUNNING").upper()

            if stage_id:
                stage_id = int(stage_id)
                if stage_id == 1 or LATEST_EVENT["pipeline_start_ts"] is None or LATEST_EVENT["status"] in ("PASS", "FAIL", "IDLE"):
                    reset_pipeline(branch, commit, now_ts)
                finish_previous_stages(stage_id, now_ts, "passed")
                for st in LATEST_EVENT["stages"]:
                    if st["id"] == stage_id:
                        st["status"] = "running"
                        st["start_ts"] = now_ts
                LATEST_EVENT["status"] = "RUNNING"
                LATEST_EVENT["sound_trigger"] = f"STAGE_{stage_id}"
                print(f"[{LATEST_EVENT['timestamp']}] Этап {stage_id} запущен ({commit})")

            elif status in ("PASS", "FAIL"):
                if LATEST_EVENT["pipeline_start_ts"] is None:
                    reset_pipeline(branch, commit, now_ts)
                finish_previous_stages(4, now_ts, "passed")
                for st in LATEST_EVENT["stages"]:
                    if st["id"] == 4:
                        st["status"] = "passed" if status == "PASS" else "failed"
                        st["duration"] = round(now_ts - (st["start_ts"] or now_ts), 1)
                    elif st["id"] == 5 and status == "FAIL":
                        st["status"] = "skipped"
                LATEST_EVENT["status"] = status
                LATEST_EVENT["branch"] = branch
                LATEST_EVENT["commit"] = commit
                LATEST_EVENT["reasons"] = data.get("reasons", [])
                LATEST_EVENT["warnings"] = data.get("warnings", [])
                LATEST_EVENT["sound_trigger"] = status
                if status == "FAIL":
                    LATEST_EVENT["pipeline_end_ts"] = now_ts
                print(f"[{LATEST_EVENT['timestamp']}] OPA Policy Gate: {status} ({commit})")

            elif status == "DEPLOYED":
                finish_previous_stages(6, now_ts, "passed")
                LATEST_EVENT["status"] = "PASS"
                LATEST_EVENT["pipeline_end_ts"] = now_ts
                LATEST_EVENT["sound_trigger"] = "DEPLOYED"
                print(f"[{LATEST_EVENT['timestamp']}] Деплой завершён ({commit})")

            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(json.dumps({"ok": True}).encode("utf-8"))
        else:
            self.send_response(404)
            self.end_headers()

if __name__ == "__main__":
    server = HTTPServer(("0.0.0.0", PORT), DashboardHandler)
    print(f"🚀 DevSecOps Mission Control запущен: http://localhost:{PORT}")
    server.serve_forever()
