import json
import os
import sys
import urllib.request

payload = {
    "commit": os.getenv("CI_COMMIT_SHORT_SHA", "local"),
    "branch": os.getenv("CI_COMMIT_REF_NAME", "mr"),
}

if "--stage" in sys.argv:
    idx = sys.argv.index("--stage")
    payload["stage"] = int(sys.argv[idx + 1])
elif "--deployed" in sys.argv:
    payload["status"] = "DEPLOYED"
else:
    try:
        with open("deny.json", encoding="utf-8") as f:
            data = json.load(f)
        reasons = data["result"][0]["expressions"][0]["value"]
    except Exception as e:
        print(f"Не удалось прочитать deny.json: {e}")
        reasons = ["Ошибка чтения отчёта OPA"]

    payload["status"] = "PASS" if len(reasons) == 0 else "FAIL"
    payload["reasons"] = reasons

body = json.dumps(payload).encode("utf-8")
url = "http://" + "host.docker.internal" + ":8090/api/event"
req = urllib.request.Request(
    url,
    data=body,
    headers={"Content-Type": "application/json"},
    method="POST"
)

try:
    with urllib.request.urlopen(req, timeout=3) as resp:
        print(f"Событие отправлено на дашборд (HTTP {resp.status})")
except Exception as e:
    print(f"Дашборд недоступен: {e}")
