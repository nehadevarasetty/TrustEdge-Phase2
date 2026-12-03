"""PowerShell 5.1 readiness checks for prepared physical scripts.

Validates encoding (UTF-8 BOM + ASCII body) that caused Windows PS 5.1
parser failures when UTF-8 em-dashes were misread as CP1252 ``â€"``
(injecting a stray quote that broke strings / try-catch).

Where ``pwsh`` or Windows ``powershell.exe`` is available, also runs the
real language parser. On macOS CI without Windows PowerShell 5.1, the
parser step is reported as skipped — not as a silent pass for PS 5.1.
"""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = (
    'mild_if_http_burst.ps1',
    'strong_syn_probe.ps1',
    'windows_preflight_validate.ps1',
)


class PowerShell51EncodingTests(unittest.TestCase):
    def test_utf8_bom_and_ascii_body(self):
        for name in SCRIPTS:
            path = ROOT / name
            raw = path.read_bytes()
            self.assertTrue(
                raw.startswith(b'\xef\xbb\xbf'),
                f'{name} must start with UTF-8 BOM for Windows PowerShell 5.1',
            )
            body = raw[3:]
            non_ascii = [b for b in body if b > 127]
            self.assertEqual(
                non_ascii, [],
                f'{name} body must be ASCII-only (found non-ASCII bytes)',
            )
            # Classic mojibake source: UTF-8 em dash U+2014
            self.assertNotIn(b'\xe2\x80\x94', raw)
            text = body.decode('ascii')
            self.assertNotIn('\u2014', text)
            self.assertNotIn('â€', text)

    def test_no_unquoted_le_in_write_host_strings(self):
        """Regression: '<= 2' inside a double-quoted string broke after mojibake."""
        mild = (ROOT / 'mild_if_http_burst.ps1').read_bytes()[3:].decode('ascii')
        self.assertNotIn('<=', mild)
        self.assertIn('at most 2 seconds', mild)

    def test_safety_bounds_preserved(self):
        mild = (ROOT / 'mild_if_http_burst.ps1').read_bytes()[3:].decode('ascii')
        strong = (ROOT / 'strong_syn_probe.ps1').read_bytes()[3:].decode('ascii')
        self.assertIn('TargetHost = "192.168.10.1"', mild)
        self.assertIn('TargetPort = 8080', mild)
        self.assertIn('MaxRequests must be 1..120', mild)
        self.assertIn('DelayMs must be 100..5000', mild)
        self.assertIn('TargetPort = 9', strong)
        self.assertIn('MaxAttempts must be 101..200', strong)
        self.assertIn('DelayMs must be 20..1000', strong)
        self.assertIn('Dispose-TcpAttempt', strong)
        self.assertIn('Resolve-LabIdentity', mild)
        self.assertIn('Resolve-LabIdentity', strong)

    def test_optional_powershell_parser(self):
        engine = shutil.which('powershell.exe') or shutil.which('powershell') or shutil.which('pwsh')
        if not engine:
            self.skipTest(
                'Windows PowerShell 5.1 / pwsh not installed on this host; '
                'encoding checks passed — PS 5.1 execution remains PENDING on Windows'
            )
        # Prefer Windows powershell.exe when both exist.
        for name in SCRIPTS:
            path = ROOT / name
            # Language parser only — does not execute script body.
            ps = (
                "$e=$null;$t=$null; "
                f"[void][System.Management.Automation.Language.Parser]::ParseFile("
                f"'{path}', [ref]$t, [ref]$e); "
                "if ($e) { $e | ForEach-Object { $_.ToString() }; exit 1 } "
                "else { 'PARSE_OK' }"
            )
            proc = subprocess.run(
                [engine, '-NoProfile', '-NonInteractive', '-Command', ps],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(
                proc.returncode, 0,
                f'{name} parser failed via {engine}:\n{proc.stdout}\n{proc.stderr}',
            )
            self.assertIn('PARSE_OK', proc.stdout)


if __name__ == '__main__':
    unittest.main()
