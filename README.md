# RICOCHET / Randgrid Static Research

Evidence-backed, read-only research into the Windows RICOCHET component stack,
with the current deep dive focused on `Randgrid.sys`.

This repository contains original analysis, reproducible static-analysis tools,
and compact derived evidence. It does **not** contain Activision binaries,
extracted application bundles, private symbols, or Ghidra databases. It now
also contains a **bounded live capture** (one non-admin sample of the running
stack) — see [`docs/08-live-analysis.md`](docs/08-live-analysis.md) — but the
live evidence is a timestamped sample, not a hash-pinned input.

## Latest confirmed Randgrid results

The analyzed driver has SHA-256:

```text
4150290A810EBEBE9F9E6B5BD32C60299F9F34C3D2B6F02B89590ED49A6B895E
```

| Finding | Static result |
|---|---|
| Imported functions | 689 |
| Imports with an exact supported call form | 61 |
| Exact direct-IAT calls | 527 |
| Exact calls through local IAT stubs | 23 |
| Exception-directory runtime functions | 2,191 |
| Largest unwind range | `0x2BADC9` bytes (about 2.73 MiB) |
| `MmCopyMemory` calls | 18 |
| Process callback | thunk `0x140A294E0`, registered with `Remove = FALSE` |
| Thread callback | thunk `0x140A2AC70`; create-path system-thread/start-address inspection |
| Object callbacks | one registration record; pre/post policy still protected |
| Code Integrity | `CiValidateFileObject` x4, `CiFreePolicyInfo` x8 |
| CNG | all ten imports reached; ECDSA-P256/SHA-256 verification surface |
| Dynamic routine-name candidates | 0 non-import plaintext candidates |

The authoritative narrative is
[`docs/07-randgrid-deep-dive.md`](docs/07-randgrid-deep-dive.md). It explicitly
separates import presence, linkage stubs, exact call sites, high-confidence
inferences, and unresolved behavior.

## Live capture (dynamic complement)

[`docs/08-live-analysis.md`](docs/08-live-analysis.md) is the **dynamic**
complement to the static chain: a single non-admin user-mode process observed
the *running* RICOCHET stack (driver service, device, broker pipe, and game
memory map). The machine-generated sample is
[`evidence/live-capture.json`](evidence/live-capture.json); the probe is
[`scripts/live_capture.py`](scripts/live_capture.py) (pure `ctypes`, tiered so a
low-privilege run is safe). Headline live findings:

- the driver's device `\\.\Randgrid` **exists but is Access-Denied** to a
  non-admin opener — the `ObRegisterCallbacks` protection the static report
  inferred is now **observed firing**;
- the broker pipe `\\.\pipe\COD.Broker.v1` is **openable and peekable** by
  non-admin (the user-mode side is protected *less* than the kernel side);
- the game `cod.exe` **opens but its module/region map enumerates to zero** for
  a non-admin opener (the address space is opaque without elevation);
- only the **Steam** driver service (`atvi-randgrid_sr`) is **Running**; the
  Battle.net and MS Store variants are Stopped (per-store, on-demand driver).

The live pass is a **timestamped sample**, not a hash-pinned input, and it ran
at **tier 2** (observe + probe + trap) with **no injection, no IOCTL writes,
and no driver load/unload**.

## Reproduce the call census

Requirements:

- Python 3.11 or newer
- `pefile 2024.8.26`
- `capstone 5.0.9`
- a legally obtained local copy of the matching driver

PowerShell:

```powershell
python -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r .\requirements.txt

& .\.venv\Scripts\python.exe .\scripts\randgrid_deep_xrefs.py `
  --target 'X:\path\to\Randgrid.sys' `
  --json .\evidence\randgrid-deep-xrefs.json `
  --markdown .\evidence\randgrid-deep-xrefs.md

& .\.venv\Scripts\python.exe -m unittest discover `
  -s .\tests -p 'test_*.py' -v
```

The analyzer never loads the driver. It parses the file, hashes it, enumerates
the IAT, decodes exact RIP-relative import calls and calls to local import stubs,
maps call sites to x64 unwind ranges, and scans selected strings and dynamic-name
candidates.

## Evidence model

The reports use the following hierarchy:

1. **Observed:** file hash, PE metadata, imports, strings, signatures, service
   state, or a concrete instruction/xref.
2. **Recovered behavior:** a coherent call/data path supported by decompilation
   and raw instruction evidence.
3. **Inference:** a conclusion supported by a complete API/string set but without
   one fully recovered high-level function.
4. **Unresolved:** protected/indirect behavior that the available evidence cannot
   justify naming.

An imported API is not automatically treated as used. A six-byte IAT jump stub
is also not use evidence until a caller to that stub is recovered.

## Repository map

- [`docs/`](docs/) — the static-analysis report chain, corrections, current
  Randgrid deep dive, and the live-capture report (doc 08).
- [`scripts/randgrid_deep_xrefs.py`](scripts/randgrid_deep_xrefs.py) — tested,
  deterministic PE/IAT/stub/unwind analyzer.
- [`scripts/live_capture.py`](scripts/live_capture.py) — tiered live-capture
  probe (pure `ctypes`): observe / probe / memory-trap / optional injection.
- [`scripts/live_discover.ps1`](scripts/live_discover.ps1) — PowerShell
  live-state discovery helper (services, devices, pipes, game identity).
- [`scripts/ghidra/`](scripts/ghidra/) — read-only Ghidra evidence exporters.
- [`scripts/historical/`](scripts/historical/) — provenance scripts from reports
  05–06; not authoritative for behavior claims.
- [`evidence/`](evidence/) — compact generated JSON/Markdown without driver
  bytes, plus the live-capture sample.
- [`tests/`](tests/) — helper tests and a published-evidence contract.

## Non-goals and boundaries

This repository does not provide:

- anti-cheat bypasses, disabling, evasion, concealment, or process attachment;
- undocumented IOCTL recipes (the live pass *opens* the device but does not
  *drive* IOCTLs);
- game input automation or cheating functionality;
- redistribution of third-party proprietary binaries or decompiled source;
- claims that a plan or static capability proves observed runtime behavior.

The live-capture pass (doc 08) is a **bounded, non-admin, tier-2** observation:
it opens the device and broker pipe and enumerates the game's address space, but
performs **no injection, no IOCTL writes, and no driver load/unload**. It is a
timestamped sample, not a hash-pinned input.

The work is independent research and is not affiliated with or endorsed by
Activision, Microsoft, or the RICOCHET team. See [`NOTICE.md`](NOTICE.md) for the
publication and licensing boundary.
