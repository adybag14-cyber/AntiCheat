# 01 · Deep targets and sample identity

**Finding.** Of the 16 requested RVAs, only `A21020` is a listed Ghidra start. Three requests selected a containing function and 12 produced `NOFUNC`. All 81 historical call records associated with the 15 non-entry requests have different bytes at their recorded RVAs in this image. Treat the labels as historical search terms. The four exported C files alone do not establish the named behaviors.

## Evidence and scope

- **Current file.** The measured SHA-256 of `raw/driver-generic.sys` is `0C04E36FB133F1A007E64680C353BC7BFD19169DC47F0AECB2DFE6E72DDFF012` (size `C24000`, matches `raw/MANIFEST.md:8`). PE file offsets `110`, `118` and `138` give entry `C18000`, image base `140000000` and SizeOfImage `C29000`. The import table has 690 named slots from `A73000` through `A745C8`. Addresses below are hex RVAs unless marked otherwise.
- **Earlier file.** `evidence/generic0-deep-xrefs.md:3–7` records SHA-256 `4150290a810ebebe9f9e6b5bd32c60299f9f34c3d2b6f02b89590ed49a6b895e`, entry `C61000` and 689 slots. That hash also differs from the original recorded in `raw/MANIFEST.md:7`. In the companion JSON, filtering `direct_transfers` and `stub_transfers` to `kind=call` with `runtime_function.begin_rva` in the target list gives 76 direct and 5 via-stub calls. At each `instruction_rva` I compared the full recorded `bytes` to the current file. Zero matched, and none of those RVAs appeared in the current call scan below.
- **Ghidra.** Row numbers refer to `raw/decompiled-deep/_summary.txt:1–16` and follow `tools/ghidra_scripts/DecompileTargets.java:26–41`. The script tries containment and exact lookup before decompilation (lines 53–64). `NOFUNC` means no function was selected. `OK` reports the selected start. Its size counts body addresses (lines 70–73, 87–90), so adding size to start cannot establish containment. I compared all requests with `raw/decompiled-deep/_function_list.txt:1–8872`.
- **PE ranges.** The exception directory at `60EE68` (size `78A8`, header file offset `188`) has 2,574 slots of 12 bytes. The last, at `616704`, has begin `4E39705` greater than end `2CAF6F`. I counted all other records satisfying begin ≤ request < end. A single range is shown as `[begin,end)`. For overlaps I give the count and one example. These are independent of Ghidra's function bodies.

## Target cross-check

**Reading the table.** H is a line in `evidence/generic0-deep-xrefs.md`. In the current column, `start/call` identifies a Ghidra start and the call instruction. A single call RVA means both coincide. C3.6650 means `raw/decompiled/funcs_0003.c:6650`. I checked x64 RIP-relative calls to named import slots and relative calls through RIP-relative import jump stubs in executable sections (headers at file offsets `1F0`, `290`, `308`). The four BCrypt rows use the stub form. Sites marked **bytes only** lack a matching named call in the C corpus. The columns compare evidence for an API, without assuming equivalent callers across files.

| # | Historical request and source | Deep result | Current PE coverage of request | Current entry or import evidence |
|---:|---|---|---|---|
| 1 | `entry_point C61000` H6 | NOFUNC | Outside image | `C18000` in INIT, range `[C18000,C1802C)`, C8.196 |
| 2 | `device_create 2EE05C` H162 | NOFUNC | 7 incl. `[2EDF47,2EE090)` | IoCreateDevice `548667/54866A` C3.6650 |
| 3 | `crypto_verify_signature 2BF93D` H250 | NOFUNC | None | BCryptVerifySignature `32C882/32C885` C1.11451 |
| 4 | `crypto_import_keypair 2ED23A` H248 | NOFUNC | 3 incl. `[2ED216,2ED998)` | BCryptImportKeyPair `3E0DA9/3E0DAC` C2.5837 |
| 5 | `crypto_hash_data 2C2516` H252 | OK inside `2C23E7` | 5 incl. `[2C22A2,2C3685)` | BCryptHashData `4DDF12/4DDF15` C3.346 |
| 6 | `crypto_create_hash 428E4E` H251 | NOFUNC | None | BCryptCreateHash `4FF5AF/4FF5B2` C3.3027 |
| 7 | `process_notify_register 2D7D22` H156 | NOFUNC | 2 incl. `[2D7AE7,2D86CD)` | PsSetCreateProcessNotifyRoutineEx `475549/47554C`, `49BDA9/49BDAC`, `A65D79` C2.13242, C2.13965, C7.7679 |
| 8 | `thread_process_notify AA1128` H158–159 | NOFUNC | .data, none | PsSetCreateThreadNotifyRoutine `A65D96` C7.7705 shares PE range `[A65BB8,A65DB8)` with `A65D79` in row 7 |
| 9 | `ci_validation A21020` H237–239 | OK exact `A21020` | `[A21020,A2966B)` | CiValidateFileObject `A256AF`, `A26912`, `A26B30` C4.6321, C4.9497, C4.9940 in this range. `A2A9B3` C5.2502 falls outside |
| 10 | `object_callbacks AB2C18` H153 | NOFUNC | .data, none | ObRegisterCallbacks `A6E5FA` C7.8874 |
| 11 | `process_peb 2EE513` H215 | NOFUNC | 5 incl. `[2EDF23,2EE716)` | PsGetProcessPeb `4AE7D9/4AE7DC`, `A5429D`, `A5A819` C2.15415, C6.2903, C6.14067. **Bytes only** at `3ED3D9`, `3FB862` to slot `A744F8` |
| 12 | `open_process 2CCBA4` H186 | NOFUNC | 2 incl. `[2CC9ED,2CDDAB)` | ZwOpenProcess **bytes only** at `2E761E` to slot `A743E0`. Caller unresolved |
| 13 | `terminate_process 350A88` H207 | OK inside `3509DE` | `[34FED0,35128E)` | ZwTerminateProcess `2CE363/2CE366`, `31F33F/31F342` C0.15065, C1.10337 |
| 14 | `open_object_by_name 2BD8D6` H228 | NOFUNC | None | The historical import is ObReferenceObjectByName. Current `35397B/35397E` C1.17169 |
| 15 | `query_virtual_memory A8C754` H185, H187–190 | NOFUNC | .data, none | H185 identifies MmCopyMemory. H187 places ZwQueryVirtualMemory in the next range. Current ZwQueryVirtualMemory `A52C16`, `A5EC9D`, `A5F43E`, `A5FAB5` C5.15302, C7.1853, C7.3934, C7.5599 |
| 16 | `query_info_thread A2AC70` H191 | OK inside `A2AC6F` | `[A29670,A2AE0F)` | ZwQueryInformationThread `A2AEC2` C5.3663 in `[A2AE10,A2B669)` |

## What the four outputs establish

**Evidence.** The three interior requests fall inside individual instructions on a static x64 decode. `2C2516` falls in `[2C2515,2C2518)` on the branch from `2C23ED` to `2C2454` (C0.12229–12249). `350A88` falls in `[350A85,350A89)` (C1.16708–16715). `A2AC70` falls in `[A2AC6F,A2AC72)` (C5.3261–3268). The sole exact start `A21020` is a five-byte jump to `A52B8A` (C3.10755–10762). The three .data requests lie in `[A77000,C16AF0)`, a section without the execute flag (section header at file offset `240`).

**Inference.** Row 9 supports a CI association at the PE range level. The named calls belong to distinct Ghidra starts. For the remaining rows, the present evidence supports indexing the current entry and named references separately from the historical labels. No execution, reachability, callback activity or enforcement outcome is inferred.
