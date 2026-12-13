# 03 · Callback names and registration evidence

**Finding** — The process and thread callback arguments resolve to `A29670` and `A2AE10`. The process-object pre-operation pointer resolves to `A21020`, which also has three CI call sites. The process removal flag remains unknown at `47554C` and `49BDAC`.

**Scope** — Hex RVAs in `raw/driver-generic.sys`, SHA-256 `0C04E36FB133F1A007E64680C353BC7BFD19169DC47F0AECB2DFE6E72DDFF012`. The [target audit](01-targets.md) rules out carrying over the old `2D7D22`, `AA1128` and `AB2C18` labels. I followed direct branches in the file, treating calls as returning and inspecting direct callees separately. This establishes static references, without assuming feasible branches, successful registration or callback activity.

## Proposed names

Each row is a **high-confidence inference** about a role. The left column distinguishes the actual entry address from the destination of its first jump. The right column gives the evidence.

| Entry → first destination | Proposed name | Decoded evidence |
|---|---|---|
| `A65BB8 → A26A88` | `RegisterProcessObjectAndThreadCallbacks` | `328F42` calls this entry. Its three calls are the process API at `A65D79`, object helper at `A65D86` and thread API at `A65D96`. |
| `A29670 → C24638` | `ProcessNotifyEx` | `A252DD` clears EDX (Remove = 0), `A252DF` loads RCX with `A29670` and `A252E6` jumps to `A65D79`, calling `PsSetCreateProcessNotifyRoutineEx` through `A744D8`. |
| `A6E1B8 → A595C4` | `RegisterProcessObjectCallbacks` | Direct callee of `A65D86`. The stack header and output pointer at `C246E4–C24718` feed `ObRegisterCallbacks` at `A6E5FA` through `A73D78`. |
| `A21020 → A52B8A` | `ProcessObjectPreOperation` | `C20B50` loads `A21020` and `C20B57` stores it at offset `+10` in the operation record selected at `C24709–C2470D`. |
| `A2AE10 → A5FDBC` | `ThreadNotify` | `A723A4` loads RCX with `A2AE10` and `A723AB` jumps to `A65D96`, calling `PsSetCreateThreadNotifyRoutine` through `A74210`. `A5FDBC–A5FDBF` tests R8B. Zero branches via `A2B668` to the return at `A2BE9F`. The other branch includes `PsLookupThreadByThreadId` at `A2AE41`. |

**Registration order** — Both `A236F6` and `A2AA0E` jump to `A65D70 → A252DD`. After the process call, `A65D80 → A65D02 → C21EE8` tests EAX. The nonnegative branch stores 1 at `A6009E` and proceeds to `A65D86`. The next test at `C26C07` precedes the transfer at `C26C0F` to `A723A4`. Negative results at `C21EEA`, `C26C09` or `A2B144` converge at `A65DA3 → A26100` with a return at `A26114`.

**Object identity** — Interpreting the bytes as the x64 registration layout, `C246ED` supplies the header at `[rbp-49]`, `C246FE` writes version `0100` and count 1, and `C24709–C2470D` links the record at `[rbp-11]`. Its fields are the imported `PsProcessType` pointer from `A74498` at `A6E245–A6E24C`, mask 3 at `A6E23D–A6E242`, the pre-operation pointer above and a zero post-operation pointer at `A5CC5A`. Each field store precedes the call on every decoded direct path from `A6E1B8` to `A6E5FA`. `C24BEE` reads back the output slot supplied at `C246E4`.

**CI cross-check** — Following branches from `A21020` finds `CiValidateFileObject` calls at `A256AF`, `A26912` and `A26B30`. The fourth call to slot `A73058` at `A2A9B3` belongs to the graph from `A29670`. See [region calls](03-regions.csv).

## Cleanup and unresolved arguments

**High confidence for the API calls only.** These six fragments begin with `pop rax / popfq / pop rcx`. The first argument comes from the incoming stack. The names in [03-names.csv](03-names.csv) use `Call_<API>_<entry>`.

| API and slot | Entry → call → first continuation | Second entry → call → first continuation |
|---|---|---|
| `ObUnRegisterCallbacks` · `A73D80` | `301108 → 30110B → 4F7981` | `464274 → 464277 → 59BBF2` |
| `PsRemoveCreateThreadNotifyRoutine` · `A744E0` | `32CA6A → 32CA6D → 4FECF4` | `52AFF8 → 52AFFB → 4EA78E` |
| `PsSetCreateProcessNotifyRoutineEx` · `A744D8` | `475549 → 47554C → 4F698E` | `49BDA9 → 49BDAC → 4F637A` |

**Unresolved** — Neither `475549` nor `49BDA9` sets DL before the call. Their continuations join the corresponding object and thread paths at `140F39` and `132F39`. Unrelated calls at `2C359E` and `2D38BB` also join those destinations via `571979` and `31FADD`. Shared continuations therefore cannot establish process removal, cleanup order or a match to the registered thread pointer or object handle.
