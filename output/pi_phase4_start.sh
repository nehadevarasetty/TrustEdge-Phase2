#!/bin/bash
set -euo pipefail

echo "=== Start core services ==="
docker start trustedge-lab-dns trustedge-lab-wan-sink trustedge-lab-webserver
sleep 2
docker start trustedge-lab-firewall

echo "=== Wait firewall healthy ==="
for i in $(seq 1 40); do
  h=$(docker inspect -f '{{.State.Health.Status}}' trustedge-lab-firewall 2>/dev/null || echo starting)
  echo "health=$h"
  [ "$h" = "healthy" ] && break
  sleep 3
done
[ "$(docker inspect -f '{{.State.Health.Status}}' trustedge-lab-firewall)" = "healthy" ]

echo "=== Verify running code markers inside firewall ==="
docker exec trustedge-lab-firewall python3 -c '
from pathlib import Path
import trustedge
p=Path(trustedge.__file__).parent
det=(p/"detection.py").read_text()
print("has_%100", "% 100" in det)
print("has_freeze", "refit on rolling traffic is disabled" in det)
html=(p/"static"/"phase1.html").read_text()
print("liftInFlight", "_liftInFlight" in html)
print("auth_session", "/auth/session" in html)
'

echo "=== Start device containers ==="
docker start trustedge-lab-laptop trustedge-lab-iot-camera \
  trustedge-lab-iot-thermostat trustedge-lab-phone trustedge-lab-printer

sleep 3
docker ps --format "table {{.Names}}\t{{.Status}}"

echo "=== API auth + devices still Q ==="
cd /opt/trustedge-p1-stage/lab
set -a; source .env; set +a
LOGIN=$(curl -s -X POST http://127.0.0.1:8080/p1/auth/login \
  -H "Content-Type: application/json" \
  -d "{\"username\":\"operator\",\"password\":\"${TRUSTEDGE_OPERATOR_PASSWORD}\"}")
echo "$LOGIN" | python3 -c "import json,sys; d=json.load(sys.stdin); print('login', d.get('status'), d.get('data',{}).get('role'))"
TOK=$(echo "$LOGIN" | python3 -c "import json,sys; print(json.load(sys.stdin)['data']['token'])")
# session + refresh
curl -s -H "Authorization: Bearer $TOK" http://127.0.0.1:8080/p1/auth/session | python3 -c "import json,sys; d=json.load(sys.stdin); print('session', d.get('status'), d.get('data',{}).get('role'))"
curl -s -X POST -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" -d "{}" \
  http://127.0.0.1:8080/p1/auth/refresh | python3 -c "import json,sys; d=json.load(sys.stdin); print('refresh', d.get('status'), bool(d.get('data',{}).get('token')))"
# public status
curl -s -o /dev/null -w "status_http=%{http_code}\n" http://127.0.0.1:8080/p1/status
curl -s -H "Authorization: Bearer $TOK" http://127.0.0.1:8080/p1/devices | python3 -c '
import json,sys
for x in json.load(sys.stdin).get("data") or []:
  print(x["ip"], x.get("name"), "tier", x.get("tier"), "trust", x.get("trust_score"), "AE", x.get("model_info",{}).get("autoencoder") if isinstance(x.get("model_info"),dict) else "n/a")
'
# dashboard root
curl -s http://127.0.0.1:8080/ | python3 -c "import sys; t=sys.stdin.read(); print(\"html_lift\", \"_liftInFlight\" in t, \"len\", len(t))"
# volume still attached
docker inspect trustedge-lab-firewall --format '{{range .Mounts}}{{.Name}}->{{.Destination}}{{"\n"}}{{end}}'
