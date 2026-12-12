# Codex Handoff Brief — Static Decomposition

> Operating brief for the coding agent working in this repo. Read this file
> first and follow it. (Equivalent of a root AGENTS.md, kept here because the
> root path is approval-protected in the authoring environment.)

You are continuing a **static decomposition** of a kernel-mode anti-cheat driver
sample. Everything you need is in this worktree. Work statically only: read,
disassemble, decompile, cross-reference, write reports. **Never execute the
driver and never claim runtime behavior you did not observe.**

## Target

- `raw/driver-generic.sys` — x64 PE kernel driver with vendor-identifying
  material removed (no Authenticode certificate, no debug/PDB payload, no
  vendor strings). ImageBase `0x140000000`, entry `0xC18000`, 690 imports.
  SHA-256 `0C04E36FB133F1A007E64680C353BC7BFD19169DC47F0AECB2DFE6E72DDFF012`.
- Code sections equal original+REPL: the only diffs are two verified
  same-length wide-string literal replacements (device-object name literals at
  file offsets 0xa71e68 and 0xa71e90). Every address, offset and decompilation
  result below is valid for both. Surgery record: `raw/MANIFEST.md`.
- The original signed file stays outside the repo (local recovery install).

## Provided corpus

- `raw/decompiled/funcs_0000.c … funcs_0008.c` — complete Ghidra 12.1.3 headless
  decompilation of all 8,872 functions (~4.3 MB).
- `raw/decompiled/_function_list.txt`, `_summary.txt` — function inventory and
  deep-dive target status (4 of 16 targets produced output).
- `raw/decompiled-deep/` — per-target decompilation of key functions.
- `raw/analysis/dispatch-resolution.json`, `dispatch-table-c11fa0.json` —
  dispatch-table census and resolution probes.
- `tools/ghidra_scripts/` — reusable Ghidra headless scripts.
- `docs/`, `evidence/`, `scripts/` — prior research passes (vendor names
  genericized; addresses and findings intact).

## Known structure (verify, don't trust blindly)

- **Dispatch table** at `0x140C11FA0`: 658 entries (0x292), 318 indirect calls
  across 52 functions. Call pattern:
  `(**(code **)(idx * 8 + 0x140C11FA0))(&IMAGE_DOS_HEADER_140000000, a2, a3, ret)`
  A runtime rebase loop adds `e_magic` (0x5A4D) per entry, guarded by a flag at
  `0x140A8CAE0`. Entries point at small stubs, then a thunk farm
  `0x1400010D0..0x140016F63` (1,508 × `E9` jmp).
- **Obfuscation**: mixed-boolean arithmetic (MBA) — movabs constants, xor
  chains, push/pop shuffling wrapped around sensitive calls.
- **Crypto surface**: ECDSA-P256 + SHA-256 via CNG (`BCrypt*` imports).
- **Key RVAs** (behavior known from prior passes): DriverEntry `0xC61000`;
  device-create `0x2EE05C`; signature-verify `0x2BF93D`; keypair-import
  `0x2ED23A`; hash-data `0x2C2516`; create-hash `0x428E4E`; process-notify
  `0x2D7D22`; thread-notify `0xAA1128`; CI-validation `0xA21020`;
  object-callbacks `0xAB2C18`; PEB-access `0x2EE513`; open-process `0x2CCBA4`;
  terminate-process `0x350A88`; open-object-by-name `0x2BD8D6`; query-VM
  `0xA8C754`; query-thread-info `0xA2AC70`.

## Tasks (in order; write each result to `reports/NN-<slug>.md`)

1. **01-inventory** — verify the corpus; build a function → subsystem index
   from the decompiled C and xrefs; flag the 12 deep-dive targets lacking output.
2. **02-dispatch** — finish resolving the 658-entry dispatch table: map every
   stub/thunk chain to a real function; document rebase + guard mechanics.
3. **03-naming** — propose function names from behavior (name + rationale +
   confidence), starting with the key-RVA list and the notify/callback paths.
4. **04-structs** — recover stack-struct signatures and key data structures
   (notification blocks, CI-validation context, crypto parameters).
5. **05-subsystems** — per-subsystem decomposition: process/thread telemetry,
   object callbacks, CI validation, crypto/attestation, PEB inspection,
   termination policy.
6. **06-reconstruction** — source-level reconstruction draft for the most
   security-critical path (signature verify → CI validation → enforcement).

## Subagents — authorized

You MAY spawn subagents running **gpt-6.3-astra at xhigh reasoning effort** to
parallelize decomposition (one per subsystem, or per function-range of the
decompiled corpus), per the project owner's instruction. Coordinate through
files under `reports/`: each subagent writes its own numbered report; you
integrate and de-duplicate. If your runtime has no subagent support, proceed
sequentially and note that in report 01.

## Rules

- Static analysis only. No driver execution; no "at runtime it …" claims.
- Cite addresses/RVAs for every claim; mark inference vs. evidence explicitly.
- `reports/` is your workspace. Do not rewrite `raw/` or `docs/` history.
- Python deps: `requirements.txt` (pefile, capstone, rich).
- Ghidra 12.1.3 headless (if needed): `.tools/ghidra_12.1.3_PUBLIC/`
  (gitignored, local only) with JDK 21 at
  `C:\Program Files\Eclipse Adoptium\jdk-21.0.12.8-hotspot`.
