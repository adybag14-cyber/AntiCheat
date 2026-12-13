# 03 · Proposed names

**Inference** — the strongest correction to the historical names is `ProcessObjectPreOperation` at `0xA21020`. The registration code stores its address at `0xC20B50`–`0xC20B57`. Three CI calls belong to its direct branch graph. The fourth belongs to the separate process notification graph rooted at `0xA29670`. A label such as “CI validation” would obscure the two callback identities.

[03-names.csv](03-names.csv) gives 416 unique labels, scope, confidence, and evidence. [03-regions.csv](03-regions.csv) records the calls and stops in 39 selected regions. [03-callbacks.md](03-callbacks.md) gives the independent registration and cleanup analysis. All addresses below are current RVAs. The [target audit](01-targets.md) retains the original 16 requests, including the 12 misses. The names are proposals for review. No symbols have been changed.

## Role names

| Entry | Proposed name (inference) | Confidence | Evidence (RVA) |
|---|---|---|---|
| `C18000` | `DriverEntryTransfer` | High | PE offset `110`, jump to `5CFCC8`, call-to-next `12EF39`, indirect stop `12FC80` |
| `328F3F` | `CallRegisterProcessObjectAndThreadCallbacks` | High | `328F42` calls `A65BB8`, `328F47` jumps to `547CF9` |
| `A65BB8` | `RegisterProcessObjectAndThreadCallbacks` | High | `A65D79` process registration, `A65D86` object helper, `A65D96` thread registration, with status tests `C21EE8`, `C26C07`, `A2B142` |
| `A6E1B8` | `RegisterProcessObjectCallbacks` | High | type slot `A74498` used at `A6E245`, record at `C246FE`–`C24711`, call `A6E5FA` |
| `A21020` | `ProcessObjectPreOperation` | High | candidate pre-operation pointer `C20B50`–`C20B57`, secondary argument tests `C20970`, `A57134`–`A5713C`, CI calls `A256AF`, `A26912`, `A26B30` |
| `A29670` | `ProcessNotifyEx` | High | `A252DF` forms the first argument for `A65D79`, `A252DD` zeros the second, CI call `A2A9B3` |
| `A2AE10` | `ThreadNotify` | High | `A723A4` supplies the callback at `A65D96`, flag test at `A5FDBC`, lookup at `A2AE41`, query at `A2AEC2` |
| `A53A90` | `HandleRequestWithCurrentProcessContext` | Medium | second argument saved at `A5A567`, current process/PEB at `A54294/A5429D` and `A5A810/A5A819`, completion at `A5D2B9` |
| `A5EB68` | `QueryVirtualMemoryRegions` | Medium | call from `A5953E`, three VM queries at `A5EC9D`, `A5F43E`, `A5FAB5` |
| `A52BD0` | `QueryVirtualMemoryHelper` | Medium | `A5F3A8` calls this entry, query at `A52C16` |

## Context for the full index

**Evidence** — [03-context.csv](03-context.csv) links 5,995 entries to the [function index](01-functions.csv) by `entry_rva`. Across the 39 walks, 3,746 exported starts coincide exactly with decoded instruction starts. Seven occur in more than one walk, including `0562D6`, `132F39` and `140F39`. The CSV retains all graph roots and labels. A root's name describes the region, without assigning that role to every instruction.

**Evidence** — the same file records 1,009 entries where `pop rax / popfq / pop rcx` precedes one operation and a direct jump. Each jump leads to a flag-saving continuation and then to a setup entry. For example, `32C882` has its call at `32C885`, jump at `32C88A`, continuation at `572CA2`, jump at `572DCC`, setup at `0562D6` and indirect stop at `0570EC`. Six continuation starts are absent from the exported inventory, e.g. `52956F` jumps at `5296A9` to `023BDC`. The broader count of listed flag-saving continuations is 1,282. Their first transfer is a direct jump to one of 22 distinct call-to-next setup entries ending in a jump through RAX. These counts overlap the graph membership above.

**Inference** — these are structural groupings. The 22 destinations cover multiple dispatch families. Use the [13-entry crosswalk](02-setup.md) to identify the subset supported for `C11FA0`. Other continuations stay separate, including the one at `0570EC`.

## Names for call fragments

**Naming rule** — `Call_<import>_<six-digit RVA>` describes a fragment with a specific API reference. Confidence applies to the local label. It does not imply the fragment owns the caller's policy. Of the [402 paired evidence rows](01-calls.csv), 386 start at the call or at the common three-instruction restore sequence (`pop rax`, `popfq`, `pop rcx`, e.g. `32C882`–`32C884`). These have high local confidence. Sixteen other starts have low confidence. Three unlisted restore sequences and one alternative start have medium confidence. The other 141 unpaired call candidates remain in the inventory without a proposed function name.

| Current fragment(s) | Proposed role, abbreviated | Confidence | Instruction → linkage evidence |
|---|---|---|---|
| `548667` | `Call_IoCreateDevice` | High | `54866A → A744C8` |
| `32C882` | `Call_BCryptVerifySignature` | High | `32C885 → A7246B → A73090` |
| `3E0DA9` | `Call_BCryptImportKeyPair` | High | `3E0DAC → A7245F → A73068` |
| `4FF5AF`, `4DDF12`, `3F971E` | `Call_BCryptCreateHash`, `Call_BCryptHashData`, `Call_BCryptFinishHash` | High | `4FF5B2 → A72471`, `4DDF15 → A72477`, `3F9721 → A7247D` |
| `475549`, `49BDA9` | `Call_PsSetCreateProcessNotifyRoutineEx` | High for API, mode unresolved | `47554C` and `49BDAC` → `A744D8` |
| `4AE7D9`, `3ED3D6`, `3FB85F` | `Call_PsGetProcessPeb` | High, medium, medium | `4AE7DC`, `3ED3D9`, `3FB862` → `A744F8` |
| `2E761B` | `Call_ZwOpenProcess` | Medium | unlisted prefix immediately before `2E761E → A743E0` |
| `2CE363`, `31F33F` | `Call_ZwTerminateProcess` | High for API, trigger unresolved | `2CE366` and `31F342` → `A743D8` |
| `35397B` | `Call_ObReferenceObjectByName` | High | `35397E → A744B0` identifies the import precisely |
| `A2AEC2` | `Call_ZwQueryInformationThread` | High | `A2AEC2 → A74450` |

**Uncertain boundary** — `3EE545` decodes as a relative call outside this image before reaching `3EE559`. The overlapping start `3EE556` produces the familiar restore sequence directly before that same `BCryptCloseAlgorithmProvider` call through `A72459`. Both are in the CSV. Count `3EE559` once.

**Method** — from each listed root in [03-regions.csv](03-regions.csv), follow direct jumps and both conditional successors, retaining call fall-through without entering callees. Stop at returns, interrupt instructions and unresolved indirect jumps. Addresses in each call column are sorted numerically. They do not describe one feasible path. For example, the `A21020` walk includes `A256AF`, `A26912` and `A26B30`, with a return at `A5988B`. The `A29670` walk contains `A2A9B3` and stops at `A2E79E` or `A22845`. The [function inventory](01-functions.csv) describes the narrower export-level evidence. Grouping fragments by direct branches is a separate inference.
