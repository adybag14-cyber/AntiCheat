# 04 · Recovered layouts and call signatures

**Result** — the four CI sites use a consistent nine-argument layout with two policy records, a separate buffer, and three other output addresses. The [notification layouts](04-notifications.md) cover the registration header, nested operation record and process/thread inputs. The CNG fragments support argument positions but leave concrete key, hash and signature contents unresolved.

**Notation** — hexadecimal RVAs and offsets. `F` is RBP and `S` is RSP immediately before the call. `F+30` names an address, `[F+30]` its contents. The x64 register/stack convention and semantic field names below are interpretations. The stores, reads and calls are byte-level evidence. These are views of specific stack slots, not claims of a contiguous vendor-defined C type.

## Callback and registration summary

**Evidence** — in the helper rooted at `A6E1B8`, `C246E4` and `C246ED` form `RDX = F-21` and `RCX = F-49` for `ObRegisterCallbacks` at `A6E5FA`. Header offsets `+00/+02` contain `0100/0001` at `C246FE`. The pointer written at `+20` (`C24709–C2470D`) selects `F-11`. Within that record, offsets `+00,+08,+10,+18` contain the value loaded from `PsProcessType`, mask `3`, address `A21020` and zero (`A6E23D–A6E24C`, `C20B50–C20B57`, `A5CC5A`). **Inference** — one process-object operation registration with only a pre-operation routine. Mask 3 describes the registration. It does not disclose an access decision.

**Evidence** — process notification saves the third argument at `A6F339–A6F33C`, and the CI path reads `[R15+28]` at `A5B65E`. Thread notification tests `R8B` at `A5FDBC` and uses the second argument for a thread lookup via `C224E4–C224EE` and `A2AE41`. **Inference** — these are different callback signatures. The thread query at `A2AEC2` uses a separate eight-byte local at `[F-08]` (`A26445–A26462`).

## CI call frames

**Evidence** — the object pre-operation prologue saves entry RSP in RAX, pushes five registers, sets `F = entry RSP - 7A8` and allocates `880` (`A52B8A–A52BA9`, `C2094F`). Process notify saves entry RSP and pushes five, sets `F = entry RSP - 78` and allocates `150` (`C24638`, `A2AAB9–A2AABC`, `A2142F`, `A6F314–A6F31A`). Both give `F = S + 100` in the call blocks. The following addresses are relative to each site's own frame.

| `CiValidateFileObject` call | RCX value | R9 address | `[S+20]` address | `[S+28]` address | `[S+30]` address | `[S+38]` address | `[S+40]` address | Setup evidence |
|---|---|---|---|---|---|---|---|---|
| `A256AF` | `[F+30]` | `F+100` | `F+340` | `F+80` | `F+6B0` | `F+78` | `F+70` | `A2BF7F–A2BFD5` |
| `A26912` | `[F+18]` | `F+250` | `F+2E0` | `F+98` | `F+6F0` | `F+90` | `F+88` | `A22A09–A22A3D`, `A5726A–A57291` |
| `A26B30` | `[F+20]` | `F+2B0` | `F+310` | `F+B0` | `F+730` | `F+A8` | `F+A0` | `A5A8EF–A5A8FF`, `A22808–A2283B`, `A727C5–A727DD` |
| `A2A9B3` | `[R15+28]` | `F-68` | `F-38` | `S+70` | `F` | `S+54` | `S+58` | `A5B65E`, `A4D328–A4D350`, `A23E0D–A23E2F` |

**Evidence** — EDX is `20` and R8D is zero on these setup sequences. For `A256AF` and `A26B30`, EDI is `40` and EDX is EDI minus `20` (`A27878/A2BFA0`, `A2C21B/A22822`). For `A26912`, R13D is cleared at `A210B7`, EBX becomes `30` at `A21108` and EDX becomes EBX minus `10` at `A22A33`. For `A2A9B3`, both immediate definitions of R12D give `20` (`A599ED`, `C24B95`, copied at `A23E11`). R8D clears are at `A2BFC6`, `A57276`, `A22838`, `A4D34D`. This reading assumes preservation of nonvolatile registers across intervening calls.

**Evidence** — the first three RCX slots are outputs supplied to `ObReferenceObjectByHandle` at `A255F6`, `A2685E`, `A26A7A`. The output LEAs are `A52F82`, `A5A8A8`, `A23CB1`. The type loads at `A52F7B`, `A5A8A1`, `A23CAA` use IAT slot `A74460` (`IoFileObjectType`). The fourth input comes from the callback record, with a null check at `A5B665–A5B668`.

| Inferred argument role | Evidence for the interpretation | Limit |
|---|---|---|
| 4 and 5, two policy buffers | Two sets of three 16-byte clears at `A2775D–A27780`, `A58EDB–A58EFE`, `A2C225–A2C248`, `A5D180–A5D198`. The same addresses feed `CiFreePolicyInfo` through slot `A73050` below. | `30` bytes initialized per region. This does not prove every field's type. |
| 6, auxiliary output | Qword stores at `A27867`, `A58EC2`, `A2C20A`, `A5D172`, then address passed at `A2BFC1`, `A57280`, `A727CC`, `A23E21`. | Exact type unresolved. |
| 7 and 8, buffer and in/out capacity | Calls to `A727C0` at `A25654`, `A268B2`, `A26AD0`, `A2A964` use zero and `40`. Helper broadcasts a byte at `A65C2D–A65C43` and stores at `A2C05A`. The associated initial values are stored at `A2BF97`, `A22A27`, `A22816`, `A4D32D`. | `40` is the initial capacity, not a measured digest length. |
| 9, algorithm-like output | Process notify clears a dword at `A4D343`, passes its address at `A4D328/A4D335`, then compares it to `800C` at `A6EDF2–A6EDFB`. | The comparison does not tie the result to a specific CNG instance. |

### Policy record and lifetime

**Evidence** — the first record's leading dword is checked against `30` (`A586ED`, `A586F3`, `A2370E`, `A23712`). The qword at `+10` is read at `C20EE9`, `A22949`, `A5EF83`, `C23A24`. The process path checks the nested leading dword against `48` (`A2ED44`, `A2A1DD`) and loads another pointer from `+28` (`A25E25`). The object path uses nested `+28` as a base and `+30` as a signed count, with `78`-byte stride (`A59BD1`, `A29C3B`, `A5FD7A–A5FD81` and `A4D3DC`, `A5C4F8`, `A5AA63–A5AA6A`). **Inference** — size-like headers and variable-length metadata. The bytes do not justify assigning a full certificate schema.

| CI site | Policy 1 argument → free | Policy 2 argument → free | Related object release |
|---|---|---|---|
| `A256AF` | `A5CA68 → A26DB7` | `C27456 → A26DC4` | `A26DCE` |
| `A26912` | `C243E9 → A269AC` | `C24D14 → A269B9` | `A2699F` |
| `A26B30` | `A5F715 → A26BCA` | `A6F9D2 → A26BD7` | `A26BBD` |
| `A2A9B3` | `A2AB27 → A2AB2B` | `A6F508 → A2AB35` | No paired object reference in [this graph](03-regions.csv) |

## CNG parameter reconstruction

**Evidence** — the 14 CNG call sites in [01-calls.csv](01-calls.csv) are all immediately preceded by the three-byte sequence `58 9D 59` restoring RAX, flags and RCX, e.g. `32C882–32C884`. Let `W` be RSP on entry to that sequence. Then RCX is the value at `[W+10]` and the pre-call RSP is `W+18`. RDX, R8 and R9 pass through. Under the x64 convention, arguments 5–7 occupy `[W+38]`, `[W+40]`, `[W+48]`. This explains the apparent argument gaps in `funcs_0001.c:11451` and `funcs_0002.c:5837`.

**Inference from named stub prototypes** — `funcs_0007.c:14581–14754` supplies the parameter roles below. These are API-side signatures, not evidence of individual argument values.

| Fragment → call → named stub | RCX, RDX, R8, R9 | Arguments 5–7 |
|---|---|---|
| `3E0DA9 → 3E0DAC → A7245F` import key | algorithm, import key, blob type, key output | input blob, byte count, flags |
| `4FF5AF → 4FF5B2 → A72471` create hash | algorithm, hash output, object buffer, object size | secret, secret size, flags |
| `4DDF12 → 4DDF15 → A72477` hash data | hash, input, byte count, flags | — |
| `3F971E → 3F9721 → A7247D` finish hash | hash, output, byte count, flags | — |
| `32C882 → 32C885 → A7246B` verify | key, padding info, hash bytes, hash length | signature, signature length, flags |

**Unresolved** — `ECDSA_P256`, `ECCPUBLICBLOB`, `SHA256` and `HashDigestLength` occur as UTF-16LE at `A729B0`, `A729D0`, `A729F0`, `A72A20`. Their presence supports an algorithm hypothesis. The restore sequence at `32C882` does not identify the signed payload, its origin, the verification key, actual lengths or any link from the result to the four CI sites.
