# 06 · Signature verification, file validation and conditional parameter writes

**Finding** — the supplied image supports a partial reconstruction. The strongest connected path is **process-object callback → file validation → local decision state → conditional parameter writes** (`A21020`, `A256AF`, `A545FB`, `A5EFA2`, `C2122B–C21239`). There are several possible sources of the decision state. A separate process notification callback links CI results to record bookkeeping (`A29670`, `A2A9B3`, `A22B29`, `A55700`). Neither graph establishes the proposed full sequence from `BCryptVerifySignature` at `32C885` to `ZwTerminateProcess` at `2CE366` or `31F342`.

**Reading the draft** — this is original, non-executable pseudocode. The control transfers, import identities and field accesses cited in comments are **evidence**. Names, grouping and source types are **inference**. `unknown` marks a missing data or control edge. Numbers in comments are hexadecimal RVAs. Each fragment has its own entry conditions. Listing order does not imply control flow. No driver was loaded or executed.

## 1. Signature verification fragment

```text
VerifyFragment(W, incomingRdx, incomingR8, incomingR9)            // 32C882
    key = qword(W + 0x10)                                      // 32C882–32C884
    status = BCryptVerifySignature(                            // 32C885 → A7246B → A73090
        key, incomingRdx, incomingR8, low32(incomingR9),
        qword(W + 0x38), dword(W + 0x40), dword(W + 0x48))
    continue_at_unknown_target(status_flow = unknown)           // 32C88A → 572CA2 … 0570EC
```

**Evidence** — `W` is the stack pointer before the three pops. See [04 for the argument derivation](04-structs.md). The jump at `32C88A` goes to `572CA2`. The continuation includes `0562D6 → 0562DB` and a computed jump at `0570EC`. The [branch walks](03-regions.csv) from key import `3E0DA9` and hash fragments `4FF5AF`, `4DDF12`, `3F971E` also reach this jump. These observations cannot order the calls or show that the verify result is consumed by a CI callback.

## 2. Shared CI shape

```text
ValidateSite(file, frame)                                     // one row from 04
    clear(frame.primary, 0x30)
    clear(frame.secondary, 0x30)
    clear(frame.buffer, 0x40)
    frame.capacity = 0x40
    frame.aux = 0
    frame.kind = 0
    status = CiValidateFileObject(                            // IAT A73058
        file, 0x20, 0, &frame.primary, &frame.secondary,
        &frame.aux, frame.buffer, &frame.capacity, &frame.kind)
    yield status, frame                                       // analytical grouping only
```

**Inference** — `ValidateSite` factors out repeated setup in the [four stack layouts](04-structs.md). It represents four separate call sites, with no claim of a single shared helper in the binary. The clears and argument locations are supported by `A27864/A27758/A2BF7F`, `A58EBF/A22A09/A5726A`, `A2C207/A5A8EF/A22808/A727C5` and `A5D16F/A4D328/A23E0D`. The record types and full meanings of the outputs are unresolved.

## 3. Process notification branch

```text
ProcessNotifyEx_on_file_path(process, id, info)                 // A29670, A6F339, A58631, A5863F
    file = qword(info + 0x28)                                 // A5B65E on the non-null path
    selected = false                                         // A5B662, A6F336 or A53BAE
    if file is null
        leave_this_path                                      // A5B665–A5B668
    status, frame = ValidateSite(file, process_frame)          // A2A9B3
    if signed32(status) >= 0                                  // A5A222–A5A224
        if output_and_record_checks_hold(frame)               // A6EDF2, A2370E, C23A24, A2A1DD
            item = nested_item(frame.primary)                 // A25E25, C23E21
            if local_metadata_comparisons_match(item)         // A29EAE–A29EBB, C26A5A–C26A67
                selected = true                              // A2AB24, A23FB0–A23FBB
    CiFreePolicyInfo(&frame.primary)                          // A2AB2B
    CiFreePolicyInfo(&frame.secondary)                        // A2AB35
    if selected                                              // A22B29
        consider_record_update(process, id, qword(info+0x10)) // C23B89, A2AB6B, A556F7–A5570F
```

**Evidence** — the byte tested at `A22B29` has two explicit register definitions in this graph, `A5B662` and `A2AB24`. The latter copies BL, with EBX set to one at `A23FB0–A23FBB`. The two cleanup calls preserve the distinction under the nonvolatile-register convention. The scan uses a bounded set of records (`C23B99`, `A2E079`, `A22851–A2285C`). `A2AB6B` requests storage and `A294D4–A294D7` checks the result. On the non-null path `A5D0AF–A5D0B9` clears the allocation, `A5D0BB–A5D0CA` sets fields of a separate record and `A2ABAA` initializes its mutex. The null path advances the scan via `A294DD → A2AB79 → A22851`. The separate null-input path is described in [05](05-subsystems.md).

**Unresolved** — the match's business meaning. This fragment supports conditional record maintenance. It does not establish process denial or termination.

## 4. Object pre-operation branch

```text
ProcessObjectPreOperation_selected_blocks(input)               // A21020, C20969–C20973
    // One file-reference path, selected by earlier logic.
    status, a = ValidateSite(referenced_file_A, frame_A)       // A255F6 → A256AF
    if signed32(status) >= 0                                  // A6EC91–A6EC93
        examine_optional_nested_records(a.primary)            // C20EE9, A2F578, A293B0
        // Other branches also contain separate file checks.
        // B uses A2685E → A26912. C uses A26A7A → A26B30.
    finish_A_policy_and_release_file(a)                       // A26DB7, A26DC4, A26DCE, A26DD8

    // Separate convergence block. Its input may come from several paths.
    decision_byte = merge_incoming_values()                   // A275CC, A2A0D4, A5EFA2
    if decision_byte != 0                                     // C20EDC–C20EE4
        dword(qword(input + 0x20) + 0) = 1                    // C2122B–C2122F
        dword(qword(input + 0x20) + 4) = 0                    // C20EDA, C21235–C21239
    common_exit                                              // A29639 → A2F269 … A5988B
```

**Evidence** — `C20969–C2096D` saves RDX in the frame and R13. `A5EFA6` reloads it on one incoming path. `C2122B` and `C21235` each reload the pointer at `+20`. The second dword's zero comes from `C20EDA`. The CI code has a path to the local byte at `[RSP+60]` via `A27D74` or `A5ED63` and `A545FB`. That slot is also written at `A25DF6`, `A2BFBD`, `A2F574`, `A57843`, `C20EF0` and `C26DF5`. The later read at `A5EFA2` is only one possible definition of BL at `C20EDC`. The other two are `A275CC` and `A2A0D4`. This is a static analysis of explicit register and stack operands. It does not model all possible memory aliases.

**Inference** — the two stores show a potential policy effect on operation parameters. Multiple reaching values preclude reducing the predicate to “CI failed”. The other two validation sites have independent status tests (`A58F0A`, `A58361`) and release their own resources (`A2699F–A269C3`, `A26BBD–A26BE1`, see [04](04-structs.md)). Their presence does not imply that all three calls execute on one request.

## 5. Separate termination fragments

```text
TerminationFragment(W, incomingEdx)                           // 2CE363 or 31F33F
    handle = qword(W + 0x10)                                 // 2CE365 or 31F341
    ZwTerminateProcess(handle, incomingEdx)                   // 2CE366 or 31F342 → A743D8
    continuation = unknown                                   // 133D4F or 141C75
```

**Evidence** — neither restore sequence defines EDX. The calls fall through to jumps at `2CE36C` and `31F348` into `5315F6` and `4F7418`. Their respective indirect stops are also used by cleanup fragments in [03](03-callbacks.md). That sharing leaves both handle provenance and the reason for termination unresolved.

## Cross-check of the missing edges

**Evidence** — I expanded the [direct branch walks](03-regions.csv) through directly called internal helpers, counting named imports separately and stopping at indirect transfers. This checks for a conventional direct call hidden behind a helper. It cannot resolve arbitrary indirect dispatch, shared state outside the selected paths or callbacks made by the operating system.

| Root | Internal calls checked, grouped by target | Result in that graph |
|---|---|---|
| `A21020` | `A72500` from `A21AE6/A21AF3/A23522/A252D2/A26EFA`, `A727C0` from `A25654/A268B2/A26AD0`, `A724A0` from `A29645` | Three CI calls. No direct CNG or termination call. |
| `A29670` | `A727C0` from `A29F09/A2A964`, `A724A0` from `A2ADE9` | One CI call. No direct CNG or termination call. |
| Shared deeper callees | `A7293C → A72980`, `A72990 → A72380` | No additional named imports. |
| `A2AE10` | 13 named calls in the [thread region](03-regions.csv), no internal call to expand | No direct CI, CNG or termination call. |
| `32C882` | Verify via `A7246B`, call-to-next at `0562D6`, indirect stop `0570EC` | No direct link to a CI site before the stop. |

**Conclusion** — an end-to-end reconstruction would require a supported flow from the verification result into the CI decision and from that decision to the incoming termination arguments. Neither is established here. The supported effects are the conditional parameter writes and record updates above. A static path does not establish that any call succeeded, any handle was restricted or any process was terminated.

**Verification** — from the repository root, run `python -I -B reports/06-verify.py` with the packages pinned in `requirements.txt`. The [read-only checks](06-verify.py) compare the inputs, function headers, IAT calls, dispatch destinations and boundaries, context rows, branch graphs, and local report links. The checks validate the underlying references. They cannot prove path feasibility or the proposed semantic names.
