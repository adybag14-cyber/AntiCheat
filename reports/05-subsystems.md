# 05 · Subsystems and their connections

**Finding** — the registration helper at `A65BB8` connects process, object and thread callbacks. File-object CI validation occurs in two of their branch graphs (`A21020` and `A29670`). The CNG verification fragment (`32C882`) and termination fragments (`2CE363`, `31F33F`) have different indirect continuations. A causal sequence from one to the next remains unproven.

All numbers in code font are hexadecimal RVAs or offsets unless identified as counts. The [call census](01-calls.csv) identifies imports and [region walks](03-regions.csv) group the fragments by direct branches. A region can contain mutually exclusive paths. The [layout tables](04-structs.md) separate local and input fields. The arrows below describe static code or data references.

## 1. Process and thread telemetry

**Evidence · process** — the first registration argument at `A252DF` is `A29670`, with EDX zero at `A252DD` before `A65D79`. The callback saves its incoming arguments at `A6F339–A6F33C`, `A58631` and `A5863F`. It separates a null third argument at `A2A26F–A2A272`. The null side includes record clearing at `C218FA–C21919`, mutex operations at `A29C1B/A29C4E` and pool release at `A29C2F`. The non-null side contains a counted string read (`A2455B`, `A5343A–A53440`, `A23FB4–A23FB8`), system-information calls (`A2A0C4`, `A2A109`, `A2A128`, `A2A16B`) and the file-object branch below.

**Evidence · process state** — a local byte is tested at `A22B29` after the two policy cleanup calls at `A2AB2B/A2AB35`. A successor at `C23B89` copies the input's `+10` field, then `C23B99`, `A2E079` and `A22851–A2285C` describe a scan with limit `0x10` and stride `0x70`. On an allocation path, `A23BA9/A2AB6B` request `0x12400` bytes, `A5D0B4–A5D0CA` clear the allocation and record metadata, and `A2ABAA` initializes a guarded mutex. Stores at `A556FC–A5570F` include the saved second input and the copied `+10` value. See [record offsets and slot reuse](04-notifications.md).

**Inference** — the two paths fit per-process record creation and retirement. They show local state management. The fields do not identify an external telemetry destination or prove that all process events receive records.

**Evidence · thread** — the callback at `A2AE10` tests R8B at `A5FDBC`. On the nonzero side, `A2AE41` looks up the thread, `A2AE53` calls `PsIsSystemThread`, and `A2AB08–A2AB0A` tests AL. The object-open and query calls are `A2AE97` and `A2AEC2`. Setup at `A26445–A26462` gives class 9, output `[RBP-8]` and size 8. The returned qword is read into RSI at `A2B178`. System query class `0B` is prepared at `A2B184–A2B18C`, with size and data calls at `A2AEE6/A2AF20`. After the count load at `A59789`, `A23C7A–A23C89` and `A6EAB8–A6EAC3` compare RSI with a range base and base plus length at stride `128`. Buffer release, handle close and object release appear at `A2AF81`, `A2AF96` and `A2B64A`. There is also a spin-lock pair at `A2AFAB/A2B640`.

**Inference** — the thread path fits a system-thread start-address check against module-like ranges. The observed comparison and synchronization do not establish the eventual use of the result. The direct branch graph from `A2AE10` has 13 calls, with no CI, CNG or termination call among them ([region row](03-regions.csv)).

## 2. Process-object callbacks

**Evidence** — process registration at `A65D79` precedes a status test at `C21EE8`. A nonnegative successor calls `A6E1B8` at `A65D86`. A further test at `C26C07` precedes thread registration at `A65D96`. The object helper stages one process-type operation record with a pre-operation address of `A21020` and a null post-operation field (`A6E245–A6E24C`, `C20B50–C20B57`, `A5CC5A`, `C246FE`, `C24709–C2470D`, call `A6E5FA`).

**Evidence** — the pre-operation graph includes a second-argument null test at `C20970`, a flag test at `A57134–A5713C`, current process/image references at `A215FF` and `A2160C`, file operations at `A2193A`, `A21966`, `A21A87`, and the CI sites below. The code at `C2122B–C21239` conditionally writes two dwords through the pointer at offset `20` of the saved input. The common epilogue at `A29639` goes through `A2F269` to `A5988B`.

**Inference** — these writes support modification of operation parameters. The bytes alone do not identify the exact union variant, the effective rights granted, a device access outcome or any terminated process. Registration cleanup has its own [evidence and unresolved arguments](03-callbacks.md) at `30110B`, `464277`, `32CA6D`, `52AFFB`, `47554C` and `49BDAC`.

## 3. Code Integrity validation

**Evidence** — `CiValidateFileObject` uses IAT `A73058`. `CiFreePolicyInfo` uses `A73050`. Each row identifies a file source, a status test and corresponding policy addresses from [04](04-structs.md). The order of rows does not prescribe an execution order.

| Source graph | File source evidence | Validation → status test | Paired policy frees |
|---|---|---|---|
| Object `A21020` | `A255B8` open, `A255F6` reference | `A256AF → A6EC91` | `A26DB7`, `A26DC4` |
| Object `A21020` | `A26828` open, `A2685E` reference | `A26912 → A58F0A` | `A269AC`, `A269B9` |
| Object `A21020` | `A26A44` open, `A26A7A` reference | `A26B30 → A58361` | `A26BCA`, `A26BD7` |
| Process `A29670` | input field `+28` at `A5B65E` | `A2A9B3 → A5A222` | `A2AB2B`, `A2AB35` |

**Evidence** — the first object path loads nested data at `C20EE9`, tests its count at `A2F578`, and scales an index by `78` at `A293B0`. The next two paths inspect a base and count at `A59BD1/A29C3B` and `A4D3DC/A5C4F8`. The process branch checks output and record fields (`A6EDF2–A6EDFB`, `A586ED`, `A2370E`, `C23A24`, `A2ED44`, `A2A1DD`, `A25E25`). Byte-wise XOR and multiply loops follow, for example at `A5410B–A5411B` and `A23555–A23565`. A local result reaches the test at `A22B29` after the frees.

**Inference** — returned metadata participates in local classification. The process callback's byte-wise arithmetic is separate evidence from the imported signature-verification call at `32C885`. An algorithm identity or a trust verdict cannot be inferred from a status test alone.

## 4. Cryptography and possible attestation

**Evidence** — the [IAT and call census](01-imports.csv) has 14 CNG call sites through ten distinct six-byte jump stubs at `A7244D` through `A72483`. These include provider opens at `2DD83B/36E1FC`, property calls at `2D4D9E/4184B4`, key import at `3E0DAC`, hash operations at `4FF5B2/4DDF15/3F9721`, signature verification at `32C885`, key and hash destruction at `4DD3CA/334DAF`, and provider closes at `2E8B48/3EE559/4127CD`. The [parameter table](04-structs.md) identifies the register and stack inputs.

**Evidence** — each of those 14 local fragments shares a downstream call-to-next at `0562D6` and indirect transfer at `0570EC` ([region rows](03-regions.csv)). The separate `A59534 → A69D54 → 5CF880` path also leads to `0562D6`. That common tail is outside the [13 verified jumps for the C11FA0 table](02-setup.md).

**Inference** — `ECDSA_P256`, `ECCPUBLICBLOB`, `SHA256` and `HashDigestLength` at `A729B0/A729D0/A729F0/A72A20` are consistent with public-key verification. Shared dispatch and nearby literals do not identify a signed object, a key holder, a remote party or an attestation protocol. No register or memory provenance connects the hash output at `3F9721` to the signature input at `32C885` in these local fragments.

## 5. PEB and virtual memory

**Evidence** — two current-process → PEB → current ID sequences lie in the `A53A90` request graph. The sites are `A54294/A5429D/A542AE` and `A5A810/A5A819/A5A827`. RAX is saved at `A59461–A59464` and `A2B986–A2B989`. A request-completion call occurs at `A5D2B9`. There are three additional PEB references at `4AE7DC`, `3ED3D9`, `3FB862`, the latter two without matching C call entries. The region at `A53A90` calls `A5EB68` at `A5953E`. Its three virtual-memory queries are `A5EC9D/A5F43E/A5FAB5`. The direct call at `A5F3A8` reaches `A52BD0`, containing a fourth query at `A52C16`.

**Inference** — the current-process paths combine bits of the PEB address and process ID (`C21BD0–C21BE4`, `A2B1BE–A2B1C7`, `A5396B–A53973`). Neither trace establishes a PEB field read or a flow of that pointer into a VM query. See [the separate provenance check](05-peb.md) for exact reads and confidence.

## 6. Process termination

**Evidence** — `2CE363` and `31F33F` each restore RAX, flags and RCX, then call `ZwTerminateProcess` at `2CE366/31F342` via `A743D8`. The next jumps lead to `5315F6/4F7418`. The [direct branch walks](03-regions.csv) reach `132F39/140F39`, then stop at `133D4F/141C75`. The two are [verified C11FA0 transfers](02-setup.md). The separate open-process candidate at `2E761E` uses `A743E0` and its walk stops at `29170B`.

**Unresolved** — the incoming handle and status, the identity of any target and the policy selecting either termination fragment are unknown. The CI graphs at `A21020` and `A29670` contain neither termination call. The [reconstruction](06-reconstruction.md) preserves the missing links.
