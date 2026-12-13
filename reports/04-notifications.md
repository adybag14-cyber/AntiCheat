# 04 · Registration and notification layouts

Static x64 disassembly of `raw/driver-generic.sys` (hash in [03-callbacks](03-callbacks.md)). Numbers are hex RVAs, offsets and byte widths. Registers refer to the indicated callback's own frame after its prologue. I followed direct branches, treated calls as returning with nonvolatile registers preserved, and checked which assignments reach the field accesses. **Evidence** is the decoded access or value. **Inferences** are field roles and record boundaries. The file does not establish successful registration, branch feasibility or complete SDK types.

## Object registration and callback

`A6E1B8` leads to frame setup at `A595C4–A595E0`. At `A6E5FA` (`ObRegisterCallbacks` via `A73D78`), RCX points to header H = RBP−49 (`C246ED`). RDX points to an independent eight-byte output at RBP−21, cleared at `C246E4–C246E8` and read at `C24BEE`. The observed spans of H and its operation record O are `28` and `20` bytes.

| Offset | Evidence at instruction RVAs | Inference |
|---|---|---|
| H+00, +02 | Dword `00010100` at `C246FE` | Two words, version `0100` and count 1 |
| H+04, +18 | Zero from `A5CC65`, `A6E255–A6E259` remains in four and eight bytes respectively | Possible padding and null context |
| H+08, +0A, +10 | Dword `00140014` at `C24711`, pointer to RBP+0F at `C246FA/C24705` | Two lengths of `14` bytes and a buffer, likely a counted altitude string |
| H+0C | `C246E1` reads four bytes at RBP−1D **before** `C246E8` clears the overlapping output. `C246F1` copies that old value into H. | Unknown, possibly padding. The earlier vector clear does not prove zero here. |
| H+20 | `C24709–C2470D` stores O = RBP−11 | Operation array pointer |
| O+00, +08 | `A6E245–A6E24C` copies the qword from import slot `A74498` (`PsProcessType`). `A5CC5F–A5CC61` clears eight bytes at +08, then `A6E23D–A6E242` writes dword 3. | Type reference and operation mask, upper four bytes zero |
| O+10, +18 | Code pointer `A21020` at `C20B50–C20B57`, zero qword at `A5CC5A` | Pre-operation handler and absent post-operation handler |

The length is corroborated by `C246F4`, `A2EE8F`, `C22FAF` and `C2127E–C21280`, which set up a `14`-byte clear at RBP+0F after the call. A word at RBP+23 (`A2612C`, `A2C138`) is outside that count.

At `A21020`, RDX is saved in R13 and [RBP+40] and null-tested (`C20969–C20973`). The input has a dword at **+04** with bit 0 tested (`C20967`, `A57134–A5713C`), a qword at **+08** used in comparisons (`A22F99/C27018`, `A2A0D0/A58CC7`), and a pointer at **+20**. One conditional path reloads the pointer twice and writes dwords 1 and 0 at its **+00** and **+04** (`C20EDA–C20EE4`, `C2122B–C21239`). R13 can also arrive from the saved input at `A5EFA6`. The two stores do not identify a union variant or prove an access decision.

## Process notification · A29670

`A252DF → A65D79` supplies this entry to `PsSetCreateProcessNotifyRoutineEx`. The prologue places RBP at RSP+100 (`C24638`, `A2AAB9–A2AABC`, `A2142F`, `A6F314–A6F31A`). A process reference, ID and optional creation descriptor are plausible roles for the three arguments.

| Input or slot | Evidence at instruction RVAs |
|---|---|
| RCX, RDX | Saved as qwords at [RSP+68] and [RBP−70] respectively (`A5863F`, `A58631`). `A58621` compares the first, `A556FC–A55700` copies the second. |
| R8 = P | Saved in R15 and [RSP+70] at `A6F339–A6F33C`. `A2A26F–A2A272` separates null and non-null paths. `A599E8` restores R15 on a path that reused it. |
| P+38 → D | Qword checked at `A2455B–A24562`. D+00 and +02 are words, D+08 a qword (`A5343A–A53440`, `C250D9`, `C24678`). The allocation size is the value at D+00 plus two (`A53D92/A29FAE`). D+08 supplies bytes copied using D+00 (`A23FB4–A23FB8`, `A29B03–A29B0E`), then read as words (`A25E76–A25E7A`). A counted wide string fits. Its meaning and the precise role of D+02 remain unverified. |
| P+28, P+10 | `A5B65E–A5B668` loads and tests the former qword. `C23B89–C23B94` copies the latter to [RSP+70]. This slot has already been cleared and its address reused (`A5D172`, `A23E1C–A23E21`). R15 still holds P at `C23B89`, then changes at `C23B99`. |
| [RSP+5C], [RSP+54] | Dword lengths for system queries `0B` and `05`. First setup and calls `A6EA8B–A6EA9E`, `A2A0C4`, `A22988–A22991`, `A28FC7–A28FD2`, `A2A109`. Second `C2379D`, `C216AA–C216B9`, `A2A128`, `A6E489–A6E492`, `A25E3D–A25E48`, `A2A16B`. |
| [RBP−78], [RSP+58], [RSP+50] | Saved `05` buffer pointer (`A26029`, `A213F7`, `A5F1DC/A2A8F0`), dword index (`A5F064–A5F06B`, `C24040`, `C25E70–C25E78`) and one byte carried between lock calls (`A2A213/A53C26`, `A5EE3C/A2A8B5`). The lengths and index have limited lifetimes. `A4D32D` and `A4D343` overwrite [RSP+54] and [RSP+58]. |

**Per-process records (inference).** Let B be the value saved at [RBP−80] (`A2A26B`) and restored at `C23B90`. Take each record's origin as **B+48+70×i**. The loop uses a cursor at B+68, tests its −10 qword, advances by 70 and compares the index with 10 (`C23B99`, `A2E079`, `A22851–A2285C`). `A555F8` independently scales the index by 70. These offsets are **record-relative**, distinct from P.

| Offset | Evidence at instruction RVAs |
|---|---|
| +00, +08, +10 | Qwords from saved RDX (`A556FC–A55700`), P+10 (`C23B89/C23B94`, `A5570A–A5570F`) and a transformation of saved RCX (`A55593–A556F7`). The null-P side zeros all three at `C218FA–C21914`. |
| +18 | `A29BE0` writes a qword. Sources include `FFFF` (`A55705–A5571E`) or a dword in the high half combined with a word in the low half (`A58B07–A58B18`). `C21901/C21919` stores `FFFF` on the clear path. |
| +20 | Address passed to `KeInitializeGuardedMutex` (`A5D0BB/A2ABAA`), with matching acquire and release references (`A5FA3B/A29C1B`, `A2BDAE/A29C4E`). |
| +58, +60, +68 | Qwords 0, `80`, and a pointer to a `12400`-byte allocation (`C23B8D`, `A23BA9/A2AB6B`, `A294D1`, `A5D0AF–A5D0CA`). `A2946B/A29C2F` supplies the pointer to a free call. `A2BDB2–A2BDC0` clears the three. Their count or capacity semantics remain unresolved. |

## Thread notification · A2AE10

`A723A4 → A65D96` supplies this entry to `PsSetCreateThreadNotifyRoutine`. Zero R8B branches to a return (`A5FDBC–A5FDBF`, `A2B668`, `A2BE9F`). Otherwise RBP = RSP+50 (`C224D8–C224DB`). `C224E4–C224E7` replaces incoming RCX with incoming RDX before the first call. The thread ID interpretation of RDX follows from that call. No use of incoming RCX is evident before the overwrite.

| RBP offset | Evidence at instruction RVAs | Inference |
|---|---|---|
| +48 | Qword zeroed and addressed at `C224DF/C224EA` for `PsLookupThreadByThreadId` (`A2AE41`), read at `C274A0/A2AE53` and `A2A1C4/A2B64A` | Referenced thread object |
| −10 | Qword zeroed and addressed at `A5CC26–A5CC2F` for `ObOpenObjectByPointer` (`A2AE97`), read at `A26445` and `A26CB1/A2AF96` | Handle passed to query and close |
| −08 | Eight-byte output, class 9 at `A26449–A2645E/A2AEC2` (`ZwQueryInformationThread`), read into RSI at `A2B178`. `A58B2D–A58B65` reuses the slot for arithmetic. | Address-like query result, then scratch |
| +40 | Dword at `A2B17C–A2B18C/A2AEE6` for system query `0B`, increased by `9400` at `C21EA2–C21EB0`, reused at `A2AD41–A2AD4B/A2AF20` | Buffer length |

**Shared query layout.** Both `0B` consumers read a dword count at buffer+00, then use a `128` stride with a qword at buffer+18+128×i and dword at buffer+20+128×i as a range base and size. Compare `A59789`, `A23C7A–A23C89`, `A6EAB8–A6EAC3` with `A5C4BB`, `A2708C–A2709B`, `A272B0–A272BB`. The separate `05` buffer uses a dword step at +00 (`C27550–C27559`), a dword bound at +04 (`A5F06B/C25E78`) and a qword at +120+50×i (`A4D023–A4D02D`). These are observed accesses, leaving the exact header sizes and intervening fields open.
