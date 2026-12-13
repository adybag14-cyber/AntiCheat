# 02 · Dispatch resolution

**Result** — [02-slots.csv](02-slots.csv) maps **658 of 658 slots** to distinct non-stub instruction bodies. Each row includes the table RVA, stored qword, signed jump displacement, destination, an example instruction with its RVA and each first indirect transfer or return. **Zero** of the 658 bodies is an entry in [the Ghidra list](01-functions.csv). The mapping resolves native code destinations. A named source function per slot is unsupported.

## How to read the map

**Evidence** — `[0xC11FA0,0xC13430)` contains `0x292` eight-byte values. Every value agrees with the same index in `raw/analysis/dispatch-table-c11fa0.json`. Its `target` field points to the stub, while the eight bytes under `detail` match the **destination** in all 658 rows. For index *i*, read the qword at `0xC11FA0 + 8i` as RVA *s*. Every *s* starts with an x64 `E9 rel32`. The destination is `s + 5 + signed displacement`. The first instruction there is a move in 656 cases, a push at `0x0DFB6D` and `rdtsc` at `0x019FD7`. No additional unconditional entry jump is required.

| Index | Slot RVA | Stored stub → body | Evidence inside the body | First boundary |
|---:|---|---|---|---|
| 0 | `C11FA0` | `004089 → 0969CD` | word add at `096A36` | `096ADE` indirect jump |
| 1 | `C11FA8` | `030AA9 → 016A32` | word add at `016A9B` | `016AF4` indirect jump |
| 82 | `C12230` | `0AEB15 → 0B722B` | locked decrement at `0B72DE` | `0B72FD` return |
| 183 | `C12558` | `04FE38 → 0F9B90` | zero stores beginning `0F9B9A` | `0F9C9C` indirect jump |
| 184 | `C12560` | `04FE3D → 0DFB6D` | stack alignment at `0DFB82` | `0DFE06` indirect call |
| 268 | `C12800` | `04D488 → 00E1DD` | self move at `00E1DD`, word read at `00E1F4` | `00E234` indirect jump |
| 385 | `C12BA8` | `09AD05 → 019FD7` | timestamp instruction at `019FD7` | `01A071` indirect jump |
| 657 | `C13428` | `0A327D → 100928` | byte XOR at `10099F` | `1009F7` indirect jump |

**Evidence** — stubs span starts `0x00138F`–`0x0F97F9`, body starts `0x0024DF`–`0x12CE28` (inclusive extrema in the CSV). The handoff's interval `[0x0010D0,0x016F63)` contains 1,508 bytes equal to `E9`, including data or operands at unknown alignment. Only 63 of these 658 stub starts and 19 of the body starts lie in that interval. The byte at `0x0010D0` itself does not decode as a near jump. The byte count cannot establish a contiguous thunk array.

## Setup and guard

**Evidence** — the [setup audit](02-setup.md) follows the base calculation and guard in the actual instructions. Let *B* represent the symbolic base of the image. The call at `0x12EF39` supplies *B* + `0x12EF3E`. The subtractions at `0x12F0DD` and `0x12F0E1` leave *B*. The addition at `0x12FB94` uses that register, the stride at `0x12FB9A` is eight, and `0x12FB9E`–`0x12FBA1` loop through the count. The qword at `0xA8CAE0` is both row zero's `+0xDC` field (`0xA8CA04 + 0xDC`) and the comparison value for the setup. Its file value is `0xC11FA0`, distinct from the address *B* + `0xC11FA0`. See the linked audit for the compare, writeback and other rows.

**Inference** — the comparison distinguishes unadjusted and adjusted table addresses. The additive quantity is the image base. The decompiler's `IMAGE_DOS_HEADER...e_magic` spelling in `funcs_0000.c:1424–1429` misidentifies the value. Adding the literal word `0x5A4D` from RVA zero would contradict both the register derivation and the 658 observed stub addresses.

**Evidence** — the 318 records in `dispatch-resolution.json` count lines referencing the table across 52 C headers. They include assignments and comparisons such as `funcs_0000.c:1413,1422` as well as the indexed expression at line 1436 (header `0x1096DE`). The [audit](02-setup.md) distinguishes duplicated C renderings from individual transfer addresses. The count 318 cannot be used as the number of calls.

## What the bodies establish

**Evidence** — starting at each body, decoding both successors of direct conditional branches and following direct jumps to the first indirect transfer or return yields 38,975 distinct instruction starts covering 170,288 bytes. The per-row extent in [02-slots.csv](02-slots.csv) is the highest instruction end, not a source-function bound. Index 186 has a five-byte gap in this walk. No byte is shared between the decoded bodies. Of the 658 rows, 652 have one indirect jump boundary, two have two (indices 185 and 186 at `0x0E07B2/0x0E0808` and `0x0EB20D/0x0EB293`), three have returns (`0x0B72FD`, `0x0E0D9D`, `0x0EA8BE`), and one has an indirect call (`0x0DFE06`). The boundary deliberately stops before any assumptions about a callee or return. There is another call encoding at `0x0DFE2D` later in the byte stream.

**Evidence** — 647 bodies contain both a shift left by three and an add of `0xDC` (per-row RVA columns). Index 1 reads a word through the pointer associated with `RBP+0xB4` at `0x016A9F`–`0x016AB4`, scales it and reads a pointer via `RBP+0xDC` at `0x016AB9`–`0x016ACD`, applies a signed delta at `0x016AE4`–`0x016AF1` and jumps at `0x016AF4`. Index 657 shows the analogous sequence at `0x1009A2`–`0x1009F7`.

**Inference** — distinct arithmetic, data movement and control operations followed by shared indexed transfers support an interpreter-handler model. The CSV's motif column names a salient instruction or pattern, not a full opcode specification. In particular, the timestamp read at `0x019FD7` does not by itself establish a timing policy. The next index after an indirect branch, the set of feasible paths and the association of any one slot with higher-level CI, notification or process policy remain unresolved.
