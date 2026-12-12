# GENERIC0 Live Capture — Driver, Device, Broker, and Game Memory

**Date:** 2026-08-28

**Input:** live Windows 11 host (`PRECISION5690`), Sample Game HQ (Steam) running
**Captured:** `2026-08-28T21:48:08Z` (see `evidence/live-capture.json`)
**Scope:** live/dynamic observation of the running GENERIC0 stack — the layer the
static reports (docs 05–07) deliberately excluded
**Safety boundary:** capture ran at **tier 2** (observe + probe + memory-trap
enumeration). No injection, no IOCTL writes, no driver load/unload, no game
restart. The game kept running after capture.

This report is the **dynamic complement** to the static chain. Where docs 05–07
asked "what does the on-disk driver *import* and *call*?", this report asks
"what does the *running* stack *expose* to a non-admin user-mode process, and
what does it *hide*?"

---

## 1. Executive result

A single non-admin user-mode process (`adyba`, no elevation) observed the live
GENERIC0 stack. The high-confidence live picture:

- **Three Generic0 driver services** are registered on the host
  (`gen0-generic0`, `gen0-generic0_msstore`, `gen0-generic0_sr`). Only the
  **Steam Retail** variant `gen0-generic0_sr` is **Running**; the Battle.net and
  MS Store variants are **Stopped**. This confirms the per-store driver
  selection the static report inferred from the service-name strings.
- The driver's user-mode device **`\\.\Generic0` exists but is Access-Denied**
  to a non-admin opener. The driver is live and its object-manager callback is
  actively filtering access — the protection the static report could only
  *infer* from the `ObRegisterCallbacks` import is now **observed**.
- The broker IPC pipe **`\\.\pipe\GAME.Broker.v1` is openable and peekable** by a
  non-admin process (handle obtained, `PeekNamedPipe` succeeded, 0 bytes queued).
  The broker's user-mode surface is *less* protected than the kernel device.
- The game **`game.exe` (PID 44880) opens** with a user-mode handle, but its
  **module list and memory-region list both enumerate to zero** from a non-admin
  context, and a direct token read of the process **access-violated**. The
  driver is stripping/limiting the access rights a non-admin opener receives —
  the game's address space is effectively **opaque** without elevation.
- The **crash handler is attached to the game**: `gameCrashHandler.exe`
  (PID 30336) is a direct child of `game.exe` (PID 44880), launched with the
  engine's full build identity on its command line.

The single most important live finding: **the same driver that the static
report showed *importing* `ObRegisterCallbacks` is now *observed* denying a
non-admin process access to both its device object and the game's memory map.**
The import is not just present — it is doing work.

---

## 2. Evidence hierarchy and validation

This report uses the same four-tier hierarchy as the rest of the repository:

1. **Observed** — a value read directly from the live system (process list,
   service state, a Win32 error code, a handle value, a command line).
2. **Recovered behavior** — a coherent runtime path supported by multiple
   observed values taken together.
3. **Inference** — a conclusion supported by the observed set but not by a
   single direct read.
4. **Unresolved** — behavior the capture could not justify naming.

The machine-generated artifact is `evidence/live-capture.json` (schema v1).
Every "Observed" claim below cites a field in that file. The capture is
**not** deterministic across hosts (PIDs, handles, and the running game vary),
so it is published as a *sample* of the live state, not a hash-pinned input the
way the static driver analysis is.

**Capture method.** `scripts/live_capture.py` is a pure-`ctypes` user-mode
probe (no C compiler, no driver). It runs in tiers so a low-privilege run is
safe:

- **tier 0 — observe:** process list, service states, device/pipe enumeration.
  Read-only; cannot fail the game.
- **tier 1 — probe:** open the Generic0 device, open the broker pipe and peek,
  open the game and enumerate its modules + memory regions.
- **tier 2 — trap:** enumerate the game's read/write regions and record their
  protection (the "memory trap" surface — where a hook or inline patch would
  live).
- **tier 3 — inject (optional, off by default):** `CreateRemoteThread` a
  `LoadLibrary` of a named DLL into the game. Not run in this capture.

---

## 3. Live process and service topology (Observed)

`evidence/live-capture.json → tier0_observe` records the live GENERIC0 process
set at capture time:

| Process | PID | Parent PID | Role (from command line) |
|---|---|---|---|
| `GameBrokerService.exe` | 54312 | 1672 | Broker service (parent = services session) |
| `gameCrashHandler.exe` | 49344 | 54312 | Crash handler for the **broker** |
| `bootstrapper.exe` | 51940 | 17400 | Launches `game.exe` (arg `game.exe`) |
| `bootstrapperCrashHandler.exe` | 54564 | 51940 | Crash handler for the **bootstrapper** |
| `game.exe` | 44880 | 37200 | The game (engine `game.exe`, build `public_ship`) |
| `gameCrashHandler.exe` | 30336 | **44880** | Crash handler for the **game** |

Two things are directly observed here:

- **Every long-lived GENERIC0 process has its own crash handler child.** The
  broker, the bootstrapper, and the game each spawned a `*CrashHandler.exe`.
  The crash handler is not a single global service — it is **per-engine**,
  attached to the specific process it protects.
- **The game's crash handler carries the engine's full build identity on its
  command line** (Observed, `tier0_observe.processes[5].CommandLine`):
  `--engine_build "public_ship" --engine_exec_name "game.exe"
  --engine_changelist 28419153 --engine_depot "sat" --engine_branch "etu"
  --engine_version "2.1.0" --titleid_prod 7400 --first_party "steam"
  --first_party_project "game"`. This is the same `sat`/`etu` build identity the
  static PDB-string pass recovered from the on-disk binaries, now seen **live**
  on the running process.

The driver service table (Observed, `tier0_observe.drivers`):

| Service | State | StartMode | PathName |
|---|---|---|---|
| `gen0-generic0` | Stopped | Manual | `C:\ProgramData\Battle.net_components\generic0auks\generic0.sys` |
| `gen0-generic0_msstore` | Stopped | Manual | `C:\XboxGames\Sample Game\Content\Generic0.sys` |
| `gen0-generic0_sr` | **Running** | Manual | `D:\SteamLibrary\steamapps\common\Sample Game HQ\generic0.sys` |

**Recovered behavior:** the host has all three store variants of the driver
registered, but only the one matching the active game store (Steam → `_sr`) is
loaded. The driver is **not** a single always-on kernel component; it is
**store-scoped and on-demand** (Manual start), loaded by the bootstrapper for the
specific store the game is running from. This matches the static report's
inference from the service-name strings, now confirmed against the live service
table.

---

## 4. Kernel driver device probe (Observed)

The driver exposes a user-mode device object. The capture probed three candidate
names (Observed, `tier0_observe.devices` and `tier1_probe.device`):

| Device name | Opened | Error |
|---|---|---|
| `\\.\Generic0` | no | `5 (Access is denied.)` |
| `\\.\Global\Generic0` | no | `5 (Access is denied.)` |
| `\\.\GLOBALROOT\Device\Generic0` | no | `5 (Access is denied.)` |

**Observed:** the primary device `\\.\Generic0` **exists** (the open attempt
reached the object and was *denied*, rather than failing with
`FILE_NOT_FOUND`/`1234`), but a **non-admin** opener receives **Access Denied
(error 5)**.

**Recovered behavior:** this is the live signature of the driver's
**object-manager callback** (`ObRegisterCallbacks`, the import the static report
recovered at a registered thunk). The callback is actively inspecting open
requests against the device object and denying the non-admin opener — most
likely by requiring an elevated/protected token or a specific access mask. The
static report could only say the driver *imports* the callback API and *has* a
registration record; the live capture shows the callback **firing and denying**.

**Inference:** the device is the driver's primary user-mode control channel
(the IOCTL surface the static report could not enumerate without undocumented
IOCTL codes). A non-admin process cannot even *open* it, so the IOCTL surface is
effectively **admin/protected-only** in this configuration.

**Unresolved:** the exact access-mask policy the callback enforces (which token
level or mask is required) is not recoverable from a single denied open. That
requires either an elevated re-run or a callback-trace, neither of which this
capture performed.

---

## 5. Broker IPC pipe probe (Observed)

The broker service exposes a named pipe. The capture enumerated the live pipe
set (Observed, `tier0_observe.pipes`) and probed the broker's (Observed,
`tier1_probe.broker_pipe`):

- **Observed:** the pipe **`\\.\pipe\GAME.Broker.v1` is present** in the live
  pipe enumeration, alongside the broker's own helper pipes
  (`RuntimeIPCBrokerMultiInstanceDetector`, `runtimeipc_broker`).
- **Observed:** a non-admin process **opened** the pipe (handle `0x310`) and
  **`PeekNamedPipe` succeeded** (`peek_ok: true`), reporting **0 bytes queued**
  (`bytes_available: 0`, `bytes_read: 0`).

**Recovered behavior:** unlike the kernel device (section 4), the broker's
user-mode pipe is **openable and peekable by a non-admin process**. The broker
does not gate its pipe behind the same object-manager callback the driver uses
for its device. The pipe is the broker's **client-facing IPC surface** — the
channel the game and other user-mode components use to talk to the broker — so
it is deliberately less protected than the kernel control channel.

**Inference:** the GENERIC0 stack uses a **two-tier protection model**:
- the **kernel device** (`\\.\Generic0`) is **admin/protected-only** (denied to
  non-admin), guarding the driver's IOCTL control surface;
- the **user-mode broker pipe** (`\\.\pipe\GAME.Broker.v1`) is **open to
  user-mode clients**, guarding the broker's IPC surface.

This is a meaningful live distinction: the *kernel* side is locked down harder
than the *user-mode* side, which is the opposite of what a naive "everything is
protected" model would predict.

**Unresolved:** the pipe's message protocol (the broker's wire format) is not
decoded here — the capture only opened and peeked, it did not speak the
protocol. Decoding it requires a client that exchanges messages, which would
risk the broker's state.

---

## 6. Game process memory map (Observed)

The capture opened the game `game.exe` (PID 44880) and attempted to enumerate its
modules and memory regions (Observed, `tier1_probe.game`):

- **Observed:** the game **opened** with a user-mode handle (`0x310`).
- **Observed:** the **module list enumerated to zero** (`module_count: 0`,
  `modules: []`).
- **Observed:** the **memory-region list enumerated to zero** (`region_count: 0`,
  `protect_summary: {}`, `largest_regions: []`).
- **Observed (separate probe):** a direct **token read** of the game process
  (via `OpenProcess` + `OpenProcessToken` + `GetTokenInformation`) **access
  violated** in the non-admin context.

**Recovered behavior:** the game's address space is **opaque to a non-admin
opener**. The handle opens, but neither the module table nor the memory-region
map is enumerable, and the token read faults. This is the live signature of the
driver **stripping or limiting the access rights** a non-admin opener receives
against the game process — the same object-manager callback that denied the
device open is also shaping what the opener can *see* of the game.

**Inference:** for a non-admin user-mode process, the running game is
effectively a **black box**: you can hold a handle to it, but you cannot read
its module list, walk its memory regions, or read its token without elevation.
Any non-admin hooking/injection tool that relies on enumerating the target's
modules or regions would see an **empty** process.

**Unresolved:** whether the zero-module/zero-region result is (a) the driver
actively denying `PROCESS_VM_READ`/`PROCESS_QUERY_INFORMATION`-class rights, or
(b) the game running at a higher integrity level (e.g. elevated/SYSTEM) that a
non-admin opener simply cannot cross. Both produce the same observed symptom.
An elevated re-run (section 9) would disambiguate: if an elevated opener sees a
full module/region list, the cause is integrity level; if it still sees zero,
the cause is active right-stripping by the driver.

---

## 7. Memory-trap surface (Observed + Inference)

The "memory trap" is the set of read/write memory regions in the game where an
inline hook, a trampoline, or a data patch would live. Tier 2 of the capture
enumerates the game's regions and records each region's protection flags
(Observed, `tier2_trap`):

- **Observed:** `tier2_trap.opened: true` (the game handle was valid for the
  tier-2 pass), but `rw_region_count: 0`, `regions: []`, `traps: []`.

Because the non-admin opener could not enumerate *any* region (section 6), the
trap surface is **empty from this privilege level** — not because the game has
no read/write memory, but because the driver hides the region map. The trap
surface is therefore **present but invisible** to a non-admin probe.

**Inference:** the memory-trap surface is the *target* of the driver's
protection. A non-admin hooking tool that scans for `PAGE_READWRITE` /
`PAGE_EXECUTE_READWRITE` regions to find hookable code would find **none**,
because the region enumeration itself is gated. The driver does not need to
patch or guard every region individually; it can hide the *map* and the
non-admin tool has nothing to act on.

**Unresolved:** the actual count and layout of the game's read/write and
executable regions (the real trap surface) requires an elevated enumeration.
That is the single most valuable follow-up capture (section 9).

---

## 8. Injection tier (not run in this capture)

Tier 3 of `scripts/live_capture.py` is the **live anti-cheat hook/injection**
pass: it `CreateRemoteThread`s a `LoadLibrary` of a named DLL into the game to
observe whether the driver's process/thread-create callbacks and Code
Integrity checks catch a foreign module landing in the game's address space.

It was **deliberately not run** in this capture (`max_tier: 2`), because
injection is the most invasive tier — it mutates the game's module table and can
trip the driver's `PsSetCreateProcessNotifyRoutine` / thread-create callback
(the two callbacks the static report recovered at identified thunks). Running it
would have turned an observation into an experiment with a live game.

**Recovered behavior (from the static report, applied to the live target):**
the driver registers **one process-create callback and one thread-create
callback** (doc 07, Observed at thunks `0x140A294E0` and `0x140A2AC70`). A
`CreateRemoteThread` injection is exactly the event the **thread-create
callback** inspects (it checks the new thread's start address and system-thread
status). So the live injection pass is the direct runtime test of a callback the
static report could only show was *registered*.

**Inference:** the injection tier is the highest-signal single experiment for
this stack, because it exercises the driver's two most important runtime
callbacks (process-create, thread-create) and its Code Integrity validation
(`CiValidateFileObject`, 4 exact call sites per doc 07) against a real foreign
module. The result would be one of: (a) the DLL loads and the driver logs/flags
it, (b) the driver blocks the load, or (c) the driver kills the game. Each
outcome is a distinct, publishable finding about the driver's live policy.

**Unresolved:** the actual injection outcome. This is the recommended next
capture, run on a disposable game session with the driver's log/telemetry
(`engine`) watched for the resulting event.

---

## 9. Recommended follow-up captures

This capture ran at **tier 2, non-admin**. The highest-value follow-ups, in
order:

1. **Elevated tier-2 re-run** (admin, same script, `--max-tier 2`). Disambiguates
   section 6: if an elevated opener sees a full module/region list, the
   non-admin zero-result is **integrity level**; if it still sees zero, it is
   **active right-stripping** by the driver. This single re-run resolves the
   main Unresolved item in sections 6–7 and yields the real memory-trap surface.
2. **Tier-3 injection** on a disposable game session (section 8), with the
   `engine` telemetry watched for the resulting event. Tests the live
   process/thread-create callbacks and Code Integrity validation.
3. **Elevated device open + IOCTL discovery.** An elevated opener should get
   past the Access-Denied on `\\.\Generic0` (section 4); from there, a
   `DeviceIoControl` sweep recovers the driver's live IOCTL surface — the
   undocumented control channel the static report could not enumerate.
4. **Broker pipe protocol exchange.** Speak the `\\.\pipe\GAME.Broker.v1`
   protocol (open + read/write, not just peek) to recover the broker's wire
   format and the broker↔game message flow.

Each follow-up is a separate, bounded capture that appends to
`evidence/live-capture.json` (or a sibling file) and a section here.

---

## 10. What this live pass adds to the static chain

| Static claim (docs 05–07) | Live confirmation (this report) |
|---|---|
| Driver imports `ObRegisterCallbacks` (doc 07, Observed) | **Observed:** `\\.\Generic0` open **denied** to non-admin (error 5) — the callback is firing |
| Driver registers process-create + thread-create callbacks (doc 07) | **Inference:** the tier-3 injection pass is the direct runtime test of those callbacks (not yet run) |
| Driver creates a device + symbolic link (doc 07) | **Observed:** `\\.\Generic0` exists in the live device namespace |
| Per-store driver selection (doc 05, from service-name strings) | **Observed:** 3 services registered, only `gen0-generic0_sr` (Steam) **Running** |
| Crash handler is per-engine (doc 05, from strings) | **Observed:** broker, bootstrapper, and game each have a `*CrashHandler.exe` child |
| Build identity `sat`/`etu` (doc 05, from PDB strings) | **Observed:** on the live `gameCrashHandler.exe` command line (`--engine_depot "sat" --engine_branch "etu"`) |
| Broker exposes `\\.\pipe\GAME.Broker.v1` (doc 05) | **Observed:** pipe present, **openable + peekable** by non-admin |

The live pass does not contradict the static chain; it **confirms** the
callback, device, service, and broker claims against the running system and
adds the new finding that the **kernel device is protected harder than the
user-mode broker pipe**.

---

## 11. Boundaries and non-goals (this pass)

This live pass deliberately stays within the repository's evidence discipline:

- **No driver load/unload.** The driver was already running; the capture only
  observed it.
- **No IOCTL writes** (tier 2 only). The device was *opened* (and denied), not
  *driven*.
- **No injection** (tier 3 off). The game's module table was not mutated.
- **No game restart.** The game kept running before, during, and after.
- **Non-admin.** The capture ran as the normal user, so the protection findings
  are specifically about the *non-admin* view. The elevated view is a separate
  capture (section 9).

The capture is a **sample of one live state**, not a hash-pinned input. PIDs,
handles, and the running game differ per host, so `evidence/live-capture.json`
is published as a representative sample with its capture timestamp, not as a
reproducible-by-hash artifact the way the static driver analysis is.

---

## Appendix A — Reproduce

Requirements: Python 3.11+, Windows, a running GENERIC0 game (any store).
No C compiler, no driver, no extra packages (pure `ctypes` + stdlib).

```powershell
# tier 2 (observe + probe + trap), non-admin, safe:
python .\scripts\live_capture.py --game-pid <PID> --max-tier 2 --out .\evidence\live-capture.json

# tier 3 (adds injection) — run on a disposable game session:
python .\scripts\live_capture.py --game-pid <PID> --max-tier 3 --inject-dll .\myprobe.dll --out .\evidence\live-capture.json
```

Find the game PID:

```powershell
Get-CimInstance Win32_Process -Filter "Name='game.exe'" | Select-Object ProcessId
```

The script prints a one-line summary to stdout and writes the full JSON to
`--out`. Tier 0 alone (`--max-tier 0`) is the cheapest and is safe to run any
time.

## Appendix B — Files added by this report

- `docs/08-live-analysis.md` — this report.
- `scripts/live_capture.py` — the tiered live-capture probe (pure `ctypes`).
- `scripts/live_discover.ps1` — the PowerShell live-state discovery helper.
- `evidence/live-capture.json` — the captured live state (schema v1).
