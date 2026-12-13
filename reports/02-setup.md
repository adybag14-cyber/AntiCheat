# 02 · Dispatch setup and the reference count

**Static result.** The addend is the image base. The 318 records cover 52 C headers, which share **13 distinct indirect jump instructions**. The full C corpus renders those same jumps under 70 headers. See the address crosswalk below and [the slot map](02-slots.csv).

Addresses below are hexadecimal RVAs in `raw/driver-generic.sys` (SHA-256 matches `raw/MANIFEST.md:8`). Let `B` denote the image base, preferred value `0x140000000` at file offset `118`, and `T = B + 0xC11FA0`. C line references are under `raw/decompiled/`. The evidence comes from file bytes, x64 disassembly and static arithmetic. No driver execution or loading was involved.

## Evidence from one complete setup path

1. **Base.** `12EF39` is `E8 00 00 00 00` (call the next instruction). After the saves at `12EF3E–12F099`, the stack value copied to RCX at `12F0B1–12F0BB` is `B + 0x12EF3E`. The subtractions at `12F0DD` and `12F0E1` remove 5 and `0x12EF39`. RCX is saved at `12F215` and restored at `12F3B6`. Neither subtraction reads the word `4D 5A` at RVA zero.
2. **Record selection.** At `12F323–12F32A`, EAX is zero and ECX is one for `lock cmpxchg dword ptr [rbx+rbp],ecx`. The first record is `B + 0xA8CA04`, RBX is `0xD8`, EDX is `0x1A0` and EDI starts at `0x20` (`12F0E8–12F321`). Failure advances by that stride, decrements EDI, and resets the scan on exhaustion (`12F330–12F392`, `funcs_0002.c:1926–1953`).
3. **Guard.** `12F96D–12F9E4` produces `RAX = T`. `12F9E5–12FA3E` produces `RBX = 0xDC` and reads the qword at `[RSI+RBX]` into RDX. RSI is the first record. Thus `A8CAE0 = A8CA04 + DC` aliases the first record's pointer field. The locked dword is at `A8CADC`. The file contains zero there and the unadjusted qword `0xC11FA0` at `A8CAE0`. The other 31 records' `+DC` fields are zero (`A8CC80–A8FD40`, stride `1A0`). The PE relocation blocks at `A72AB0–A72ADB` cover neither these fields nor the table.
4. **Branch and loop.** Equality at `12FA45` or selection of record zero at `12FA4E` leads to the second comparison at `12FA7C`. Otherwise `12FA57–12FA77` pauses, rereads the qword and repeats. Equality at the second comparison skips to `12FC04`. On the unequal path the 32-bit constants fold to `EBX = 0x45E0F95F` and `R9D = 0x45E0EDCF` before the XOR at `12FB2F`. Their XOR is `0x1490`, shifted right three at `12FB3D` to give `0x292`. The loop at `12FB5B–12FBA1` adds RCX to each qword (`12FB94`, bytes `48 01 08`), advances eight and decrements the count. This covers `[C11FA0,C13430)`.
5. **Writeback and transfer.** `12FBA6–12FBF3` restores T and writes it to the first record's `+DC`. `12FC04–12FC21` compares and conditionally sets the selected record's `+DC` to T. The stack operand at `12FC24` supplies the index. The shift at `12FC3D` and addition at `12FC5F` give `T + 8 × index` after the paired constants cancel. `12FC80` is `FF 20`, a jump through the qword at that address.

**Inference.** The separate claim dword and pointer comparison support a shared initialization scheme. On this path only record zero can enter the addition loop, and other records wait for the pointer to equal T (`12FA45–12FA7F`). The analysis establishes neither a scheduling guarantee nor the number of times any path is taken.

## Evidence from the C and JSON counts

- `raw/analysis/dispatch-resolution.json:1321–3548` matches all 318 lines containing the literal `0x140c11fa0` after trimming whitespace and removing the header's `thunk_` prefix. Counts are 187, 89 and 42 in `funcs_0000.c:1413–28656`, `funcs_0001.c:2267–20188` and `funcs_0002.c:333–10938`, respectively. Five lines recur in each of 52 headers (table assignment, two guard tests, guard store and record comparison). A further 31 record stores and 27 indexed expressions give `5 × 52 + 31 + 27 = 318`. See `funcs_0000.c:1413,1422,1424,1429,1431–1436` and the split store at `funcs_0002.c:351–353`.
- The other 25 transfer expressions in those 52 headers use fixed slot names, 24 at `C12558` (index 183) and one at `C127F8` (267). Compare `funcs_0002.c:355–357` with `funcs_0000.c:1725–1728` at the same jump `1147B5`, and `funcs_0001.c:4858–4860` with `funcs_0000.c:1952–1954` at `12DCAC`. Ghidra warns that it rendered an indirect jump as a call. These slot names are context-specific C expressions.
- Grouping the jump warnings by their instruction address adds 13 return-address-relative headers (`funcs_0000.c:1443–3439`) and five base-plus-RVA headers (`funcs_0000.c:11789–11858,27585–27655`, `funcs_0001.c:3974–4046,6608–6672,17879–17948`). For example, `funcs_0000.c:1465,1493–1511` computes the addend as `unaff_retaddr - 0x1096E3` for the same jump `10A4E4` as the `e_magic` expression at lines 1426–1436. **Inference.** The image-base address acquired a DOS-header field name in that decompilation. The actual operation at `10A3F7` adds RCX.

## Instruction and C crosswalk

**Evidence.** Static filtering of executable sections for the paired compares, conditional branches and pause (`12FA45–12FA58`), followed by the qword add and `FF 20`, found 53 matching sequences. Folding the table and count constants leaves the 13 below. The other sequences group as 14 for `A89D9C` (count `89`, e.g. `00927A–009482`), 15 for `A8A290` (`4E6`, `0C9B1E–0C9D1F`) and 11 for `C0FCF4` (`453`, `27F6A1–27F860`). This count covers the specified instruction pattern.

Each row gives instruction RVAs. “Literal” and “All” count C headers for that jump before and after including the relative forms. The first subtraction removes 5. The next removes the call RVA. Each count test starts with `0x292`, each qword add uses RCX, and each final jump is `FF 20`.

| Call | First sub | Lock | Guard | Count test | Add | Record cmp | Jump | Literal | All |
|---|---|---|---|---|---|---|---|---:|---:|
| `1096DE` | `1098E7` | `109AE5` | `10A303` | `10A3B8` | `10A3F7` | `10A466` | `10A4E4` | 1 | 2 |
| `10F2A8` | `10F47A` | `10F69C` | `10FE29` | `10FEEB` | `10FF0B` | `10FF7B` | `10FFF4` | 3 | 4 |
| `1139E7` | `113BBB` | `113DC3` | `1145BC` | `114677` | `1146A5` | `114723` | `1147B5` | 2 | 3 |
| `12CF39` | `12D118` | `12D321` | `12DABC` | `12DB98` | `12DBD5` | `12DC31` | `12DCAC` | 8 | 9 |
| `12EF39` | `12F0DD` | `12F325` | `12FA45` | `12FB5B` | `12FB94` | `12FC04` | `12FC80` | 7 | 9 |
| `130F39` | `131105` | `1313B0` | `131B04` | `131BCC` | `131C0C` | `131C6D` | `131CFA` | 4 | 6 |
| `132F39` | `1330F6` | `133352` | `133B81` | `133C3E` | `133C7E` | `133CD3` | `133D4F` | 8 | 9 |
| `134F39` | `135100` | `135336` | `135AEC` | `135BE6` | `135C29` | `135C94` | `135D11` | 3 | 4 |
| `136F39` | `1370F1` | `13730F` | `137AEA` | `137BBC` | `137BF8` | `137C81` | `137D0F` | 4 | 5 |
| `13EF39` | `13F105` | `13F2F5` | `13FA34` | `13FAE6` | `13FB4A` | `13FBB1` | `13FC2B` | 3 | 6 |
| `140F39` | `1410E7` | `141334` | `141A84` | `141B57` | `141B8C` | `141BEB` | `141C75` | 2 | 3 |
| `15AF39` | `15B13C` | `15B37B` | `15BAD0` | `15BB95` | `15BBD2` | `15BC59` | `15BCD2` | 2 | 3 |
| `15CF39` | `15D10A` | `15D345` | `15DA75` | `15DB5D` | `15DBA9` | `15DC04` | `15DC9F` | 5 | 7 |

**Variant evidence.** At `12FBF3` the pointer is written directly. Five guard writes use a temporary value followed by a correcting operation (`114718–11471B`, `135C89–135C8C`, `137C76–137C79`, `13FBA6–13FBA9`, `15BC4E–15BC51`). For example, the XORs at `114711` and `11471B` cancel. The same final pointer value does not imply a single identical store sequence.
