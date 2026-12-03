"""Disposable-environment nft integration tests.

Runs only when Docker is available. Never mutates the host network stack.
Creates an ephemeral container with --network=none + CAP_NET_ADMIN, installs
nftables, applies TrustEdge quarantine structure, proves:

1. Target MAC can be added to quarantine_mac and verified.
2. Other MACs remain absent from the set.
3. Rollback (delete element) clears the target.
4. Failed mutations are not reported as verified (unit-covered; here we
   verify post-condition membership is authoritative).

Skipped cleanly when Docker daemon is unavailable (e.g. Mac without Docker Desktop).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

DEMO_MAC = '84:2a:fd:92:ae:91'
OTHER_MAC = 'aa:bb:cc:dd:ee:ff'
REPO = Path(__file__).resolve().parents[1]


def _docker_usable() -> bool:
    if not shutil.which('docker'):
        return False
    try:
        proc = subprocess.run(
            ['docker', 'info'],
            capture_output=True, text=True, timeout=8, check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


@unittest.skipUnless(_docker_usable(), 'Docker daemon not available')
class NftNamespaceIntegrationTests(unittest.TestCase):
    def test_add_other_unaffected_rollback_in_container(self):
        script = textwrap.dedent(f'''\
            set -euo pipefail
            apt-get update -qq
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables python3 >/dev/null
            export TRUSTEDGE_PHYSICAL_ENFORCEMENT_ARMED=1
            export TRUSTEDGE_PHYSICAL_ENFORCEMENT_LIVE=1
            export TRUSTEDGE_PHYSICAL_ENFORCEMENT_ALLOWLIST_MACS={DEMO_MAC}
            export TRUSTEDGE_PHYSICAL_ENFORCEMENT_MAC_IP_BINDINGS={DEMO_MAC}=192.168.10.79
            export TRUSTEDGE_PHYSICAL_ENFORCEMENT_SKIP_IFACE_CHECK=1
            export TRUSTEDGE_PHYSICAL_ENFORCEMENT_AUDIT=/tmp/enf-audit.jsonl
            mkdir -p /var/lib/trustedge
            echo approved > /var/lib/trustedge/physical-enforcement.live
            cd /work
            PYTHONPATH=/work python3 - <<'PY'
            from physical_phase1.enforcement import (
                build_plan, reconcile_quarantine_set, ensure_quarantine_structure,
            )
            ok, detail = ensure_quarantine_structure()
            assert ok, detail
            rows = [{{"mac": "{DEMO_MAC}", "desired_tier": "QUARANTINE",
                      "last_ip": "192.168.10.79"}}]
            plan = build_plan(rows, registry={{}})
            sync = reconcile_quarantine_set(plan, device_rows=rows)
            assert sync.attempted and sync.ok, sync.as_dict()
            assert sync.verified_quarantine_macs == ["{DEMO_MAC}"], sync.as_dict()
            assert "{OTHER_MAC}" not in sync.verified_quarantine_macs
            # Rollback
            rows2 = [{{"mac": "{DEMO_MAC}", "desired_tier": "CAUTIOUS",
                       "last_ip": "192.168.10.79"}}]
            plan2 = build_plan(rows2, registry={{}})
            sync2 = reconcile_quarantine_set(plan2, device_rows=rows2)
            assert sync2.ok, sync2.as_dict()
            assert sync2.verified_quarantine_macs == [], sync2.as_dict()
            print("NFT_INTEGRATION_PASS")
            PY
        ''')
        with tempfile.NamedTemporaryFile('w', suffix='.sh', delete=False) as fh:
            fh.write(script)
            script_path = fh.name
        try:
            proc = subprocess.run(
                [
                    'docker', 'run', '--rm',
                    '--network=none',
                    '--cap-add=NET_ADMIN',
                    # Do NOT grant SYS_ADMIN / privileged — NET_ADMIN is enough for nft in netns.
                    '-v', f'{REPO}:/work:ro',
                    '-v', f'{script_path}:/tmp/run.sh:ro',
                    'debian:bookworm-slim',
                    'bash', '/tmp/run.sh',
                ],
                capture_output=True, text=True, timeout=300, check=False,
            )
            if proc.returncode != 0:
                self.fail(
                    f'docker nft integration failed rc={proc.returncode}\n'
                    f'stdout={proc.stdout[-2000:]}\nstderr={proc.stderr[-2000:]}')
            self.assertIn('NFT_INTEGRATION_PASS', proc.stdout)
        finally:
            try:
                os.unlink(script_path)
            except OSError:
                pass


if __name__ == '__main__':
    unittest.main()
