# 01 · Inventory and function index

**Evidence.** The supplied PE matches the handoff hash. **The historical target list belongs to a different build.** The current entry is `0xC18000` → `0x5CFCC8` (file offset `0x110`, then the five-byte jump at the entry). The historical `0xC61000` exceeds this image's `0xC29000` extent (offset `0x138`). The [16-target audit](01-targets.md) compares 81 earlier call records with current bytes at the same RVAs. None match.

## Report guide

[02 · Dispatch](02-dispatch.md) follows every slot to its body. [03 · Naming](03-naming.md) associates the current code with inferred roles. [04 · Structures](04-structs.md) maps call frames and fields. [05 · Subsystems](05-subsystems.md) traces the links between those roles. [06 · Reconstruction](06-reconstruction.md) presents the supported source-level fragments and the remaining gaps. The [verification script](06-verify.py) checks the derived evidence against the supplied file.

## Identity and method

Addresses throughout these reports are hexadecimal RVAs unless marked VA or file offset. Add `0x140000000` (offset `0x118`) to get a preferred VA. Ranges are half-open unless stated otherwise. **Evidence** denotes file contents, decoded instructions or specifically identified export text. **Inference** denotes a proposed role or relationship. **Unresolved** denotes insufficient static support. A call encoding alone does not prove reachability, successful calls or any live behavior.

- **Evidence** — [input sizes and SHA-256s](01-inputs.csv) cover the 19 supplied files under `raw/`. The only PE is `driver-generic.sys`, file offsets `[0,0xC24000)`, SHA-256 `0C04E36FB133F1A007E64680C353BC7BFD19169DC47F0AECB2DFE6E72DDFF012`. Machine `0x8664`, PE32+ `0x20B`, native subsystem `1` and eight sections are recorded at file offsets `0xEC`, `0x100`, `0x144`, `0xEE`. Executable regions start at `0x001000`, `0xC18000`, `0xC20000` (section headers `0x1F0`, `0x290`, `0x308`).
- **Evidence** — certificate directory and checksum are zero (offsets `0x190`, `0x140`). The UTF-16LE text at `0xA72A68` and `0xA72A90` reads `Generic0` (offsets `0xA71E68`, `0xA71E90`). The signed original is absent. Its identity and the assertion that only specified bytes changed are provenance claims in `raw/MANIFEST.md:7–37`, not independently verified here. The digest in `raw/analysis/dispatch-resolution.json:2–7` matches that manifest's original. The older `evidence/generic0-deep-xrefs.md:3–7` describes a third digest.
- **Evidence** — the import directory is at `0xC1805C` and the IAT starts at `0xA73000` (offsets `0x178`, `0x1D0`). [All 690 named slots](01-imports.csv) comprise 674 kernel, four HAL, two CI and ten CNG imports. The exception directory is at `0x60EE68`, size `0x78A8` (offset `0x188`), outside the section named `.pdata` at `0xC17000`. The first two ranges overlap at `[0x2BBDB4,0x2BC969)`. One of 2,574 records is inverted at `0x616704`. A range by itself cannot establish a unique owner.
- **Method** — read-only static inspection of file data. No PE loading, execution, emulation, live probes or use of the existing live capture. The requested `gpt-6.3-astra` model with `xhigh` reasoning was available and used for the independent [target audit](01-targets.md). The report series follows handoff order. Rebuild this index from the repo root with `python -I -B reports/01-index.py` using the versions in `requirements.txt`. Only CSVs in this directory are written.

## Function coverage and evidence strength

**Evidence** — [01-functions.csv](01-functions.csv) contains one row per entry, including the originating C chunk and header line. The nine chunks total 4,426,671 bytes and contain 8,872 braced bodies, from `0x001000` to `0xC277BB`. All 8,872 ordered triples of entry, name and body count match `raw/decompiled-deep/_function_list.txt:1–8872`. There are only 8,834 distinct names. The count is a Ghidra body address count, not a byte span (`tools/ghidra_scripts/DecompileAll.java`, emission of `getNumAddresses()`). There are 879 bodies with warning text and 717 with `halt_baddata` (overlap possible, see `warning_tokens`, e.g. the indirect transfer warning at `0x0010CD`). Export coverage does not imply full code recovery.

**Evidence** — [01-xrefs.csv](01-xrefs.csv) has 9,791 syntactic C references in 9,788 caller/token groups. It records all possible targets for each of 90 ambiguous groups. This excludes imports and token names missing from the function list. [01-calls.csv](01-calls.csv) separately maps every exact RIP-relative call to an IAT slot (526) and every relative call to a six-byte IAT jump (20) found by scanning all executable bytes. The 656 jump stubs themselves are counted separately in [01-imports.csv](01-imports.csv). Of 546 call candidates across 62 names, 402 across 59 names have the same API in C and in a straight-line decode from an exported entry, capped at the smaller of 256 bytes and its body count. The remaining 144 are retained without that corroboration. In particular `ZwOpenProcess` at `0x2E761E` has only the instruction evidence.

**Inference** — the CSV's subsystem is a local association. The following rows partition the 8,872 entries by strongest index evidence. A neighbor's role does not establish the purpose of a caller.

| Basis in the index | Entries | Interpretation and example RVA |
|---|---:|---|
| C and local call | 402 | Strong local API association, e.g. `0x32C882` contains `0x32C885` via `0xA7246B` |
| Jump and C edge chain | 377 | Each first direct jump agrees with the sole uniquely named C successor through to an anchor, e.g. `0x2BCD91` → `0x12CF39` |
| One C edge only | 130 | Weaker proximity to one API family, e.g. `0xA21187` names `0xA26828` |
| C name only | 46 | Import token without the local instruction match, e.g. `0x2C25CF` |
| C literal or indexed transfer | 53 | 52 table-related exports including `0x1096DE`, plus `0x001000` |
| PE or IAT jump only | 15 | Entry `0xC18000` and 14 listed linkage stubs, e.g. `0xA7246B` |
| Ghidra label | 610 | 606 thunks and four guard labels, e.g. `0x01FB96`, `0xA2C67C` |
| No specific anchor | 7,239 | Unassigned by this rule, e.g. `0x016F63`. Retained for review |

**Later cross-check** — join [03-context.csv](03-context.csv) by `entry_rva` to see the named branch graph or instruction pattern for 5,995 entries. It adds structural context to 4,961 of the 7,239 unassigned rows above, e.g. `0xA52B8A` belongs to the graph from `0xA21020`. The other 2,278 lack both kinds of association. A structural match alone does not identify a business purpose.

## Deep exports

**Evidence** — both lists are in `raw/decompiled-deep/`. The 12 **NOFUNC** results in `_summary.txt:1–16` are entry `0xC61000`, device `0x2EE05C`, verify `0x2BF93D`, import key `0x2ED23A`, create hash `0x428E4E`, process notify `0x2D7D22`, thread notify `0xAA1128`, object callbacks `0xAB2C18`, PEB `0x2EE513`, open process `0x2CCBA4`, object by name `0x2BD8D6`, query VM `0xA8C754`. Three are in non-executable data and one lies outside the image. The four **OK** files represent `0x2C2516` → `0x2C23E7`, `0xA21020` → `0xA21020`, `0x350A88` → `0x3509DE`, `0xA2AC70` → `0xA2AC6F`. Only the CI request is an exact start. See [per-target evidence](01-targets.md) for instruction boundaries and current candidates.

**Decision** — use current import identities and call RVAs throughout [02](02-dispatch.md)–[06](06-reconstruction.md). Preserve historical labels as search terms only.
