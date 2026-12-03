# Windows delivery — revised UDP multiport probe

**Prepared:** 2026-12-03 (local repository copy only; not transferred to Windows by this step)  
**Canonical SHA-256 (must match before use):**

```
b73cce5981ef521178b18b07d7ff7494415705a5572abc5d5ec5ccd4518578fd
```

## Files in this folder

| File | Role |
|------|------|
| `udp_multiport_probe.ps1` | Canonical revised script (same bytes as repo path below) |
| `udp_multiport_probe_revised.ps1` | Identical byte copy for unambiguous naming |
| `SHA256SUMS` | Independent hash record for both filenames |

**Repo sources (byte-identical to this artifact):**

- `lab/scripts/prepared_physical_attacks/udp_multiport_probe.ps1`
- `lab/scripts/prepared_physical_attacks/udp_multiport_probe_revised.ps1`
- repo-root `udp_multiport_probe_revised.ps1`

**Key revision:** `$PiSshTarget = 'pi@192.168.31.19'`

## How to place on Windows (operator)

1. Copy **one** of the `.ps1` files from this folder (or from the Mac repo via USB / shared folder / SCP / AirDrop).
2. On the Windows laptop, preferred destination:

   ```text
   %USERPROFILE%\Downloads\udp_multiport_probe.ps1
   ```

   Replace any older Downloads copy.

3. Verify hash **on Windows** before running anything:

   ```powershell
   Get-FileHash -Algorithm SHA256 "$env:USERPROFILE\Downloads\udp_multiport_probe.ps1"
   ```

   Expect:

   ```text
   b73cce5981ef521178b18b07d7ff7494415705a5572abc5d5ec5ccd4518578fd
   ```

4. Confirm the management SSH line:

   ```powershell
   Select-String -Path "$env:USERPROFILE\Downloads\udp_multiport_probe.ps1" -Pattern 'PiSshTarget'
   ```

   Expect: `pi@192.168.31.19`

5. Do **not** execute the probe until a separate gated demonstration approval is given. This delivery step is file placement + hash check only.

## Encoding note

File is UTF-8 with BOM, LF line endings (matches the repository source). PowerShell 5.1 accepts this; if your editor rewrites CRLF, re-check the SHA-256 — any rewrite changes the hash.
