"""Rebuild the task 01 metadata in this directory. Reads one fixed PE as bytes."""
from collections import Counter, defaultdict
import csv
import hashlib
from pathlib import Path
import re
import struct

import capstone
import pefile

OUT = Path(__file__).resolve().parent
RAW = OUT.parent / "raw"
IMAGE = RAW / "driver-generic.sys"
EXPECTED = "0c04e36fb133f1a007e64680c353bc7bfd19169dc47f0aecb2dfe6e72ddff012"


def hx(n):
    return f"0x{n:06X}" if n is not None else ""


def rows(filename, fields, records):
    with (OUT / filename).open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(fields.split())
        writer.writerows(records)


def c_index(base):
    """Join by entry address. A Ghidra name need not be unique."""
    fns, names = {}, defaultdict(list)
    pat = re.compile(r"^// FUNCTION (\S+)  entry=0x([\da-f]+)  size=(\d+)$", re.M)
    for p in sorted((RAW / "decompiled").glob("funcs_*.c")):
        text = p.read_text(encoding="utf-8")
        matches = list(pat.finditer(text))
        assert len(matches) == text.count("// FUNCTION ")
        cursor, line = 0, 1
        for i, m in enumerate(matches):
            name, va, size = m.groups()
            rva = int(va, 16) - base
            assert rva not in fns
            line += text.count("\n", cursor, m.start())
            cursor = m.start()
            end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
            body = text[m.end():end]
            assert "{" in body and "}" in body and "// decompile exception" not in body
            markers = [k for k in ("WARNING:", "halt_baddata", "BADSPACEBASE",
                                   "Could not recover jumptable", "swi(") if k in body]
            clean = re.sub(r"/\*.*?\*/|//[^\n]*", "", body, flags=re.S).partition("{")[2]
            fns[rva] = (name, int(size), p.name, line, clean, "|".join(markers))
            names[name].append(rva)
    entries = (RAW / "decompiled-deep" / "_function_list.txt").read_text().splitlines()
    assert [f"{base + r:x} {v[0]} size={v[1]}" for r, v in fns.items()] == entries
    return fns, names


def transfers(pe, md, base):
    """Match the two direct encodings and calls via six-byte IAT jumps."""
    imports = {i.address - base: (d.dll.decode(), i.name.decode())
               for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports}
    executable = [(s.VirtualAddress, s.get_data()) for s in pe.sections
                  if s.Characteristics & 0x20000000]
    stubs, calls = {}, {}
    for start, data in executable:
        for m in re.finditer(rb"(?=\xff([\x15\x25])....)", data, re.S):
            i = m.start()
            r = start + i
            dest = r + 6 + struct.unpack_from("<i", data, i + 2)[0]
            if dest not in imports:
                continue
            is_call = m[1] == b"\x15"
            ins = next(md.disasm_lite(data[i:i + 6], r, 1))
            assert ins[1:3] == (6, "call" if is_call else "jmp")
            if is_call:
                calls[r] = (dest, None)
            else:
                stubs[r] = dest
    for start, data in executable:
        for m in re.finditer(rb"(?=\xe8....)", data, re.S):
            i = m.start()
            r = start + i
            target = r + 5 + struct.unpack_from("<i", data, i + 1)[0]
            if target in stubs:
                ins = next(md.disasm_lite(data[i:i + 5], r, 1))
                assert ins[1:3] == (5, "call")
                assert r not in calls
                calls[r] = (stubs[target], target)
    return imports, stubs, calls


def family(api):
    if api.startswith("BCrypt"):
        return "CNG"
    if api.startswith("Ci"):
        return "code-integrity"
    if "NotifyRoutine" in api:
        return "notification"
    if api.endswith("Callbacks"):
        return "object-callback"
    if api == "ZwTerminateProcess":
        return "termination"
    if api == "PsGetProcessPeb":
        return "PEB"
    if api.startswith(("IoCreate", "IoDelete", "IofComplete")):
        return "device-IO"
    if api.startswith("Ob"):
        return "object-reference"
    if api.startswith(("Mm", "ZwQueryVirtualMemory")):
        return "memory"
    if api.startswith("Ex"):
        return "pool"
    if "File" in api:
        return "file-IO"
    if api.startswith(("ZwQuerySystem", "KeQueryActive", "KeGetProcessor", "KeSetSystem", "KeRevert")):
        return "system-CPU"
    if api.startswith(("Ke", "ZwWait")):
        return "sync-timing-IRQL"
    if api == "ZwClose":
        return "handle"
    if api.startswith("__"):
        return "compiler"
    if api.startswith(("Ps", "IoGetCurrent", "SeLocate", "ZwOpenProcess", "ZwQueryInformationThread", "ZwAlertThread")):
        return "process-thread"
    return "other"


def main():
    content = IMAGE.read_bytes()
    assert hashlib.sha256(content).hexdigest() == EXPECTED
    pe = pefile.PE(data=content, fast_load=True)
    pe.parse_data_directories(directories=[1])
    base = pe.OPTIONAL_HEADER.ImageBase
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    fns, names = c_index(base)
    imports, stubs, calls = transfers(pe, md, base)
    api_names = {name for dll, name in imports.values()}
    by_slot, stub_by_slot = defaultdict(list), defaultdict(list)
    for site, (iat, _) in sorted(calls.items()):
        by_slot[iat].append(site)
    for r, iat in sorted(stubs.items()):
        stub_by_slot[iat].append(r)
    rows("01-imports.csv", "iat_rva dll name jump_rvas call_rvas",
         [(hx(k), *v, "|".join(map(hx, stub_by_slot[k])), "|".join(map(hx, by_slot[k])))
          for k, v in sorted(imports.items())])
    sources, graph, edges, resolved = defaultdict(list), defaultdict(set), [], {}
    ambiguous = set()
    for r, (name, size, chunk, line, body, markers) in fns.items():
        assert pe.get_section_by_rva(r).Characteristics & 0x20000000
        symbols = Counter(re.findall(r"\b([_A-Za-z]\w*)\s*\(", body))
        apis = sorted(api_names.intersection(symbols))
        for symbol, n in sorted(symbols.items()):
            if symbol in names and symbol not in api_names:
                dests = names[symbol]
                edges.append([hx(r), symbol, n, "|".join(map(hx, dests))])
                if len(dests) == 1 and dests[0] != r:
                    graph[r].add(dests[0])
                else:
                    ambiguous.add(r)
        # Walk the first straight-line prefix only. The Ghidra count is
        # a cap on bytes inspected, never assumed to be a contiguous range.
        seen, branch = [], None
        for pc, length, op, args in md.disasm_lite(pe.get_data(r, min(256, size)), r):
            if pc in calls and op == "call":
                api = imports[calls[pc][0]][1]
                if api in apis:
                    seen.append(pc)
                    sources[pc].append(r)
            if op.startswith(("j", "ret", "iret", "int", "loop", "ud", "hlt", "sys")):
                if op == "jmp" and args.startswith("0x"):
                    branch = int(args, 16)
                break
        api_hits = sorted({imports[calls[pc][0]][1] for pc in seen})
        if r == pe.OPTIONAL_HEADER.AddressOfEntryPoint:
            cat, basis = "image-entry", "PE"
        elif r in stubs:
            cat, basis = "import-jump", "IAT jump only"
        elif api_hits:
            cat, basis = "+".join(sorted(set(map(family, api_hits)))), "C and local call"
        elif "0x140c11fa0" in body:
            cat, basis = "dispatch-table", "C literal"
        elif r == 0x1000 and "0xe0" in body and "0x14c" in body:
            cat, basis = "indirect-selector", "C indexed transfer"
        elif apis:
            cat, basis = "+".join(sorted(set(map(family, apis)))), "C name only"
        elif name.startswith("_guard_"):
            cat, basis = "guard-label", "Ghidra label"
        elif name.startswith("thunk_"):
            cat, basis = "thunk", "Ghidra label"
        else:
            cat, basis = "unknown", "no specific anchor"
        resolved[r] = (cat, basis, apis, seen, branch)
    index = []
    for r, (name, size, chunk, line, body, markers) in fns.items():
        cat, basis, apis, seen, branch = resolved[r]
        neighbor, path = "", []
        if cat in ("unknown", "thunk"):
            near = sorted(x for x in graph[r] if resolved[x][1] == "C and local call")
            if near:
                neighbor = "|".join(f"{hx(x)}={resolved[x][0]}" for x in near)
                if len({resolved[x][0] for x in near}) == 1:
                    cat, basis = resolved[near[0]][0], "one C edge only"
            current, visited = r, set()
            while current not in visited and current not in ambiguous:
                visited.add(current)
                target = resolved[current][4]
                if graph[current] != {target}:
                    break
                current = target
                path.append(current)
                if resolved[current][1] in ("C and local call", "C literal", "C indexed transfer"):
                    cat, basis = resolved[current][0], "jump and C edge chain"
                    break
                if resolved[current][0] not in ("unknown", "thunk"):
                    break
            if basis != "jump and C edge chain":
                path = []
        index.append([hx(r), name, size, chunk, line, cat, basis, "|".join(apis),
                      "|".join(map(hx, seen)), hx(branch), neighbor, "|".join(map(hx, path)), markers])
    rows("01-functions.csv", "entry_rva ghidra_name body_count file header_line "
         "subsystem_inference basis C_import_tokens matched_call_rvas first_direct_jump_rva "
         "C_neighbor_anchors jump_chain_to_anchor warning_tokens", index)
    rows("01-xrefs.csv", "from_entry_rva C_call_token occurrences possible_entry_rvas", edges)
    rows("01-calls.csv", "call_rva dll api iat_rva via_jump_rva corroborating_C_entry_rvas",
         [(hx(pc), *imports[iat], hx(iat), hx(j), "|".join(map(hx, sources[pc])))
          for pc, (iat, j) in sorted(calls.items())])
    rows("01-inputs.csv", "file bytes sha256", [
        [f.relative_to(RAW).as_posix(), f.stat().st_size, hashlib.sha256(f.read_bytes()).hexdigest()]
        for f in sorted(RAW.rglob("*")) if f.is_file()])
    print(len(fns), len(names), len(edges), sum(e[2] for e in edges), sum("|" in e[3] for e in edges))
    print("IAT, jumps, calls, APIs, corroboration", len(imports), len(stubs), len(calls),
          len({imports[iat][1] for iat, _ in calls.values()}),
          Counter(len(sources[x]) for x in calls))
    print("Basis", Counter(x[6] for x in index))
    print("Families", Counter(x[5] for x in index))


if __name__ == "__main__":
    main()
