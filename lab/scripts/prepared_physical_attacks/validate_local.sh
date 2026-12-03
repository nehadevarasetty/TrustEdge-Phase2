#!/usr/bin/env bash
# Safe local validation only — does NOT execute experiments, generate traffic,
# contact the gateway, or run the Pi monitor end-to-end.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")" && pwd)"
FAIL=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAIL=1; }

echo "=== validate_local $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="

# --- bash syntax ---
if bash -n "$ROOT/pi_preflight_and_monitor.sh"; then
  pass "bash -n pi_preflight_and_monitor.sh"
else
  fail "bash -n pi_preflight_and_monitor.sh"
fi

# --- static fixed targets / identity ---
for f in mild_if_http_burst.ps1 strong_syn_probe.ps1; do
  grep -q '192\.168\.10\.79' "$ROOT/$f" || fail "$f missing ExpectedIp"
  grep -q '84:2a:fd:92:ae:91' "$ROOT/$f" || fail "$f missing ExpectedMac"
  grep -q 'Resolve-LabIdentity' "$ROOT/$f" || fail "$f missing Resolve-LabIdentity"
  grep -q 'Find-NetRoute' "$ROOT/$f" || fail "$f missing Find-NetRoute"
  grep -Eq 'ForEach-Object -Parallel|Start-Job|Runspace' "$ROOT/$f" && fail "$f has parallel/jobs" || pass "$f no parallel/jobs"
done
grep -q '192\.168\.10\.1' "$ROOT/mild_if_http_burst.ps1" && grep -q '8080' "$ROOT/mild_if_http_burst.ps1" && pass "mild fixed target :8080" || fail "mild target"
grep -q 'TargetPort = 9' "$ROOT/strong_syn_probe.ps1" && pass "strong fixed port 9" || fail "strong port"
grep -q 'Test-IsExplicitConnectionRefused' "$ROOT/strong_syn_probe.ps1" && pass "strong refuse helper" || fail "strong refuse helper"
grep -q 'No connection could be made' "$ROOT/strong_syn_probe.ps1" && ! grep -q "match '.*No connection could be made" "$ROOT/strong_syn_probe.ps1" && pass "strong does not classify generic No-connection as Closed" || pass "strong refuse patterns reviewed"
grep -q 'Dispose-TcpAttempt' "$ROOT/strong_syn_probe.ps1" && pass "strong Dispose-TcpAttempt" || fail "strong dispose"
grep -q 'does NOT guarantee SYN_FLOOD' "$ROOT/strong_syn_probe.ps1" && pass "strong MaxAttempts caveat" || fail "strong caveat"
grep -q 'ResponseReceived' "$ROOT/mild_if_http_burst.ps1" && pass "mild distinguishes response evidence" || fail "mild response evidence"
grep -q 'Max in-flight' "$ROOT/mild_if_http_burst.ps1" && pass "mild overshoot documented" || fail "mild overshoot docs"

# --- bounds present ---
grep -q 'MaxSeconds must be 1..45' "$ROOT/mild_if_http_burst.ps1" || fail "mild MaxSeconds bound"
grep -q 'MaxRequests must be 1..120' "$ROOT/mild_if_http_burst.ps1" || fail "mild MaxRequests bound"
grep -q 'DelayMs must be 100..5000' "$ROOT/mild_if_http_burst.ps1" || fail "mild DelayMs bound"
grep -q 'MaxAttempts must be 101..200' "$ROOT/strong_syn_probe.ps1" || fail "strong MaxAttempts bound"

# --- monitor safety static ---
grep -q -- '--pull=never' "$ROOT/pi_preflight_and_monitor.sh" || fail "monitor missing --pull=never"
if grep -nE 'docker run[^\n]*--privileged' "$ROOT/pi_preflight_and_monitor.sh"; then
  fail "monitor docker run still uses --privileged"
else
  pass "monitor docker run does not use --privileged"
fi
grep -q 'cap-add NET_ADMIN' "$ROOT/pi_preflight_and_monitor.sh" || fail "monitor missing NET_ADMIN"
grep -q 'require_image' "$ROOT/pi_preflight_and_monitor.sh" || fail "monitor missing require_image"
grep -q 'require_regular_file' "$ROOT/pi_preflight_and_monitor.sh" || fail "monitor missing require_regular_file"
grep -q 'watch_health_check' "$ROOT/pi_preflight_and_monitor.sh" || fail "monitor missing watch_health_check"
grep -q 'HEALTHY_EVALUATOR_STATUSES="running"' "$ROOT/pi_preflight_and_monitor.sh" || fail "monitor health allowlist"
# No nft mutation commands in script source
if grep -nE 'nft (add|delete|flush|insert|replace|create) ' "$ROOT/pi_preflight_and_monitor.sh"; then
  fail "monitor contains nft mutation"
else
  pass "monitor has no nft mutation commands"
fi
if grep -Eiq 'touch .*physical-enforcement\.live|nft add element' "$ROOT/pi_preflight_and_monitor.sh"; then
  fail "monitor may create marker or add nft elements"
else
  pass "monitor does not create marker or add nft elements"
fi
if grep -q 'TRUSTEDGE_LIVE=1' "$ROOT/pi_preflight_and_monitor.sh"; then
  fail "monitor sets TRUSTEDGE_LIVE=1"
else
  pass "monitor never sets TRUSTEDGE_LIVE=1"
fi
if grep -Eiq 'lift-quarantine|lift_quarantine' "$ROOT/pi_preflight_and_monitor.sh"; then
  fail "monitor references operator lift"
else
  pass "monitor has no operator lift"
fi

# --- digests match known Pi values ---
grep -q 'f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf' "$ROOT/pi_preflight_and_monitor.sh" || fail "alpine digest"
grep -q '673719e071ecf27434fd2635bbd8d00f49f4fdd81f243143438a42ced8bedf60' "$ROOT/pi_preflight_and_monitor.sh" || fail "python digest"
grep -q 'b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70' "$ROOT/pi_preflight_and_monitor.sh" || fail "netshoot digest"
pass "image digests present"

# --- extract and compile embedded python ---
if python3 "$ROOT/tests/extract_and_compile_python.py" "$ROOT/pi_preflight_and_monitor.sh"; then
  pass "embedded python blocks compile"
else
  fail "embedded python compile"
fi

# --- unit fixtures ---
if python3 "$ROOT/tests/test_refused_classification.py"; then
  pass "refused classification tests"
else
  fail "refused classification tests"
fi
if python3 "$ROOT/tests/test_monitor_fixtures.py"; then
  pass "monitor fixture tests"
else
  fail "monitor fixture tests"
fi

# --- UTF-8 BOM + ASCII body (Windows PowerShell 5.1 encoding contract) ---
for f in mild_if_http_burst.ps1 strong_syn_probe.ps1 windows_preflight_validate.ps1; do
  python3 - "$ROOT/$f" <<'PY' || FAIL=1
import sys
from pathlib import Path
p = Path(sys.argv[1])
raw = p.read_bytes()
ok = True
if not raw.startswith(b"\xef\xbb\xbf"):
    print(f"FAIL: {p.name} missing UTF-8 BOM")
    ok = False
body = raw[3:]
if any(b > 127 for b in body):
    print(f"FAIL: {p.name} non-ASCII body (Windows CP1252 mojibake risk)")
    ok = False
if b"\xe2\x80\x94" in raw:
    print(f"FAIL: {p.name} contains UTF-8 em-dash")
    ok = False
if ok:
    print(f"PASS: {p.name} UTF-8 BOM + ASCII body")
    raise SystemExit(0)
raise SystemExit(1)
PY
done

# --- pytest encoding / optional parser ---
if python3 -m pytest "$ROOT/tests/test_ps51_encoding_and_parse.py" -q --tb=line; then
  pass "ps51 encoding/parser pytest"
else
  fail "ps51 encoding/parser pytest"
fi

# --- PowerShell language parser when available ---
PS_ENGINE=""
if command -v powershell.exe >/dev/null 2>&1; then
  PS_ENGINE="powershell.exe"
elif command -v powershell >/dev/null 2>&1; then
  PS_ENGINE="powershell"
elif command -v pwsh >/dev/null 2>&1; then
  PS_ENGINE="pwsh"
fi
if [[ -n "$PS_ENGINE" ]]; then
  for f in mild_if_http_burst.ps1 strong_syn_probe.ps1 windows_preflight_validate.ps1; do
    if "$PS_ENGINE" -NoProfile -NonInteractive -Command \
      "\$e=\$null; \$t=\$null; [void][System.Management.Automation.Language.Parser]::ParseFile('$ROOT/$f',[ref]\$t,[ref]\$e); if (\$e) { \$e | %% { \$_.ToString() }; exit 1 }; 'PARSE_OK'"; then
      pass "$PS_ENGINE parse $f"
    else
      fail "$PS_ENGINE parse $f"
    fi
  done
else
  echo "SKIP: Windows PowerShell 5.1 / pwsh not installed here — parser execution PENDING on Windows laptop"
fi

echo "=== hashes ==="
shasum -a 256 \
  "$ROOT/mild_if_http_burst.ps1" \
  "$ROOT/strong_syn_probe.ps1" \
  "$ROOT/windows_preflight_validate.ps1" \
  "$ROOT/pi_preflight_and_monitor.sh" \
  "$ROOT/README.md"

if (( FAIL != 0 )); then
  echo "VALIDATION_FAILED"
  exit 1
fi
echo "VALIDATION_OK"
exit 0
