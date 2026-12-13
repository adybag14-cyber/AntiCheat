# 05 · PEB address use and virtual memory queries

**Finding** — Two calls in the `A53A90` graph use bits of the current process's PEB address in arithmetic with its process ID. Neither trace establishes a read or write of a PEB field. The other three calls have unresolved continuations. All locations below are hexadecimal RVAs in the supplied file. The [call inventory](01-calls.csv), [direct branch walks](03-regions.csv) and [proposed names](03-naming.md) were checked against the disassembly.

## Current process paths

**Evidence** — Both paths move the result of `IoGetCurrentProcess` into RCX, call `PsGetProcessPeb` through slot `A744F8`, save RAX in RBX and a local, then call `PsGetCurrentProcessId`. Each row follows jumps in execution order. Stack offsets are relative to RSP after `A5A54E`.

| Current process → RCX → PEB call | PEB result saved | PID call → result | Shift and combine |
|---|---|---|---|
| `A54294 → A5ED4D → A5429D` | `A59461–A59464`, local `+98` | `A542AE → A5C7B3`, R8 | `C21BD0–C21BE4` |
| `A5A810 → A6E99E → A5A819` | `A2B986–A2B989`, local `+70` | `A5A827 → C24D97`, RDI | `A2B1BE–A2B1C7 → A5396B–A53973` |

**Inference from arithmetic** — The right shift by 12 and two XORs around a 24-bit mask select address bits 12–35 and PID bits 8–15 for a 32-bit value. Subtract, shift and XOR operations consume that value at `C21C97–C21D08` and `A219C7 → A59DE4 → A533C7 → C22879`. Four dword stores populate each local buffer, at `C21D08/C21D84/C21E00/C21E7A` (`+200`) and `A2617B/C268A0/A6E1DD/C23AB3` (`+240`). Their purpose remains unresolved.

**Evidence for the read boundary** — The nearby dword loads through RAX at `C21BC0` and `A2B1B3` use pointers from `+218` and `+1F0` at `C21BB8` and `A2B1AB`. Both resolve by constant folding to the same fixed address, `FFFFF78000000330`. The byte initializers are `A5C7B6–A5C7F6` and `C24D9A–C24DDA`, the zero index comes from `A5A57F` or `A21C06`, and the eight-byte loops are `C217F8/A5903F–A5905A` and `A5CE74/A5CB93–A5CBAE`. The first subsequent direct accesses to the saved pointer slots are overwrites at `A5C16A`, `C239B4` or `A2A3E3` for `+98`, and `C20D6A` for `+70`. This check follows direct branches and call fall-through only.

## Other calls and limits

**Unresolved** — At `3ED3D8 → 3ED3D9`, `3FB861 → 3FB862` and `4AE7DB → 4AE7DC`, RCX comes from a stack pop. The returned RAX is copied or pushed at `443EB7`, `41F58A` and `5473CD`, respectively. The walks stop at indirect jumps `13FC2B`, `137D0F` and `15BCD2`. Process identity and later field access remain unknown.

**Evidence for a separate VM operation** — `A5953E` in the same `A53A90` graph calls `A5EB68`. Its three `ZwQueryVirtualMemory` sites use R13 (`C23EF5 → A5EC9D`) or RSI (`A2EEC7 → A5F43E`, `A5585B → A5FAB5`). These start at zero (`A25360/A2F559`, `A28EAE`) and change in address loops (`C26D76`, `A5678C–A567B8`, `A5C33A–A5C34F`). The fourth query uses an entry from a local array filled from those registers (`C22898`, `A29792`), read at `A723B0 → A5EDBE` and passed via `A5F3A8 → A52BD0 → A54286 → A52C16`. **Inference** — Shared caller membership establishes no flow from a returned PEB pointer to a query base.
