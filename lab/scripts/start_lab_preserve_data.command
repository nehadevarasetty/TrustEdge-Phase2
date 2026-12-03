#!/bin/zsh
# Double-click / `open` this to start the TrustEdge lab from a normal macOS
# Terminal session (avoids Cursor agent Docker socket TCC denials).
# Preserves volumes — never uses `docker compose down -v`.
set -euo pipefail
cd "$(dirname "$0")/.."
export DOCKER_HOST="${DOCKER_HOST:-unix://$HOME/.docker/run/docker.sock}"
echo "[lab] Starting compose (preserving volumes)…"
docker compose up -d --build
echo "[lab] Waiting for firewall health…"
for _ in $(seq 1 60); do
  st=$(docker inspect -f '{{.State.Health.Status}}' trustedge-lab-firewall 2>/dev/null || echo missing)
  [[ "$st" == healthy ]] && break
  sleep 2
done
docker compose ps
echo
echo "[lab] WINDOW in firewall: $(docker exec trustedge-lab-firewall printenv TRUSTEDGE_WINDOW_SECONDS 2>/dev/null || echo unavailable)"
echo "[lab] Done. Leave this window open if you want logs; otherwise close it."
read -r '?Press Enter to close… '
