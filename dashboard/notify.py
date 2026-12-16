import json
import os
import urllib.request
try:
    with open("deny.json", encoding="utf-8") as f:
        data = json.load(f)
    reasons = data["result"][0]["expressions"][0]["value"]
except Exception as e:
    print(f"Не удалось прочитать deny.json: {e}")
    reasons = ["Ошибка чтения отчёта OPA"]

if len(reasons) == 0:
    status = "PASS"
else:
    status = "FAIL"


payload = {
    "status": status,
    "commit": os.getenv("CI_COMMIT_SHORT_SHA", "local"),
    "branch": os.getenv("CI_COMMIT_REF_NAME", "mr"),
    "reasons": reasons
}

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
        print(f"Вердикт {status} успешно отправлен на дашборд (HTTP {resp.status})")
except Exception as e:
    print(f"Дашборд недоступен, пропускаем уведомление: {e}")
