"""Read-only consistency checks for these reports and this exact file.

Requires the distributions in requirements.txt. Does not import project code,
load the target as a module, emulate it, or modify files.
"""
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path
import re
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
import pefile

HERE = Path(__file__).resolve().parent
RAW = HERE.parent / "raw"
if not __debug__:
    raise RuntimeError("Run without -O so all assertions are checked")
data = (RAW / "driver-generic.sys").read_bytes()
assert hashlib.sha256(data).hexdigest() == "0c04e36fb133f1a007e64680c353bc7bfd19169dc47f0aecb2dfe6e72ddff012"
pe = pefile.PE(data=data, fast_load=True)
pe.parse_data_directories(directories=[1])
base = pe.OPTIONAL_HEADER.ImageBase
assert (base, pe.OPTIONAL_HEADER.AddressOfEntryPoint) == (0x140000000, 0xC18000)
md = Cs(CS_ARCH_X86, CS_MODE_64)
iat = {i.address - base: (d.dll.decode(), i.name.decode())
       for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports}
assert len(iat) == 690


def table(name):
    with (HERE / name).open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def h(x):
    return f"0x{x:06X}"


def values(field):
    return [int(x, 16) for x in field.split("|") if x]


def one(x):
    return next(md.disasm_lite(pe.get_data(x, 15), x, 1))


def walk(entry, stop_at_call=False):
    """Direct control flow only. No indirect edge is guessed."""
    pending = [entry]
    ins, stops = {}, {}
    while pending:
        start = pending.pop()
        if start in ins:
            continue
        assert len(ins) < 20000
        block = pe.get_data(start, 2048)
        pc = start
        for p, n, op, arg in md.disasm_lite(block, start):
            if p in ins:
                break
            ins[p] = n, op, arg
            pc = p + n
            if op.startswith(("j", "loop")):
                if arg.startswith("0x"):
                    pending.append(int(arg, 16))
                else:
                    stops[p] = (op + " " + arg).strip()
                if op == "jmp":
                    break
            if (stop_at_call and op == "call") or op.startswith(("ret", "int", "ud", "hlt", "iret", "syscall")):
                stops[p] = (op + " " + arg).strip()
                break
        else:
            assert pc > start, h(start)
            pending.append(pc)
    return ins, stops


def stop_text(stops):
    return "|".join(h(p) + " " + text for p, text in sorted(stops.items()))


def check_inputs():
    inputs = table("01-inputs.csv")
    assert len(inputs) == 19
    for row in inputs:
        b = (RAW / row["file"]).read_bytes()
        assert (len(b), hashlib.sha256(b).hexdigest()) == (int(row["bytes"]), row["sha256"])
    deep = RAW / "decompiled-deep"
    assert Counter(t.split()[0] for t in (deep / "_summary.txt").read_text().splitlines()) == {"NOFUNC": 12, "OK": 4}
    chunks = {p.name: p.read_text().splitlines() for p in (RAW / "decompiled").glob("funcs_*.c")}
    listing = (deep / "_function_list.txt").read_text().splitlines()
    assert len(chunks) == 9 and len(listing) == len(functions) == 8872
    for (x, r), expected in zip(functions.items(), listing):
        label = r["ghidra_name"]
        size = r["body_count"]
        assert expected == f"{base + x:x} {label} size={size}"
        header = chunks[r["file"]][int(r["header_line"]) - 1]
        assert header == f"// FUNCTION {label}  entry=0x{base + x:x}  size={size}"
    refs = table("01-xrefs.csv")
    assert len(refs) == 9788 and sum(int(r["occurrences"]) for r in refs) == 9791
    for row in refs:
        assert int(row["from_entry_rva"], 16) in functions
        for x in values(row["possible_entry_rvas"]):
            assert functions[x]["ghidra_name"] == row["C_call_token"]
    records = json.loads((RAW / "analysis/dispatch-resolution.json").read_text())["callsites"]
    assert len(records) == 318 and len({r["func"] for r in records}) == 52
    for r in records:
        assert chunks[r["file"]][r["line"] - 1].strip() == r["text"].strip()
    print("OK  19 input hashes, 8,872 C headers, 9,788 xref groups, 16 deep statuses, 318 source lines")


def check_imports():
    jumps, sites = {}, {}
    for row in table("01-imports.csv"):
        slot = int(row["iat_rva"], 16)
        assert iat[slot] == (row["dll"], row["name"])
        for j in values(row["jump_rvas"]):
            assert pe.get_data(j, 2) == b"\xff\x25"
            assert j + 6 + struct.unpack("<i", pe.get_data(j + 2, 4))[0] == slot
            jumps[j] = slot
        for p in values(row["call_rvas"]):
            sites[p] = slot
    assert len(jumps) == 656 and len(sites) == 546 and len(set(sites.values())) == 62
    for row in table("01-calls.csv"):
        p, slot = int(row["call_rva"], 16), int(row["iat_rva"], 16)
        assert sites[p] == slot and iat[slot] == (row["dll"], row["api"])
        _, size, op, arg = one(p)
        assert op == "call"
        if row["via_jump_rva"]:
            j = int(row["via_jump_rva"], 16)
            assert size == 5 and int(arg, 16) == j and jumps[j] == slot
        else:
            assert size == 6 and pe.get_data(p, 2) == b"\xff\x15"
            assert p + 6 + struct.unpack("<i", pe.get_data(p + 2, 4))[0] == slot
        for x in values(row["corroborating_C_entry_rvas"]):
            assert p in values(functions[x]["matched_call_rvas"])
        api[p] = row["api"]
    assert sites.keys() == api.keys()
    print("OK  690 IAT slots, 656 jump stubs, 546 calls across 62 named imports")


def check_slots():
    setup = (HERE / "02-setup.md").read_text(encoding="utf-8")
    sites = [line for line in setup.splitlines() if line.startswith("| `")]
    assert len(sites) == 13
    for line in sites:
        pcs = [int(x, 16) for x in re.findall(r"`([0-9A-F]{6})`", line)]
        ins, ends = walk(pcs[0])
        assert [ins[p][1] for p in pcs] == [
            "call", "sub", "lock cmpxchg", "cmp", "test", "add", "cmp", "jmp"]
        assert ins[pcs[0]][2] == hex(pcs[0] + 5)
        assert ins[pcs[5]][2].endswith("], rcx")
        assert ends == {pcs[-1]: "jmp qword ptr [rax]"}
    assert pe.get_dword_at_rva(0xA8CADC) == 0
    assert [pe.get_qword_at_rva(0xA8CAE0 + 0x1A0*i) for i in range(32)] == [0xC11FA0] + [0]*31
    print("OK  13 setup variants, 104 instruction locations and 32 initial pointer values")
    supplied = json.loads((RAW / "analysis/dispatch-table-c11fa0.json").read_text())["slots"]
    slots = table("02-slots.csv")
    assert len(slots) == len(supplied) == 658
    used, stubs, bodies = set(), set(), set()
    for i, (row, original) in enumerate(zip(slots, supplied)):
        slot, stub, body = [int(row[k], 16) for k in ("slot_rva", "stored_stub_rva", "body_rva")]
        assert i == int(row["index"]) == original["idx"] and slot == 0xC11FA0 + 8 * i
        assert pe.get_qword_at_rva(slot) == stub == int(original["raw_rva"], 16)
        assert one(stub)[1:] == (5, "jmp", hex(body))
        assert body == stub + 5 + int(row["e9_signed_disp32_decimal"])
        assert original["detail"] == "bytes=" + pe.get_data(body, 8).hex()
        assert stub not in functions and body not in functions
        stubs.add(stub)
        bodies.add(body)
        ins, ends = walk(body, stop_at_call=True)
        assert len(ins) == int(row["instructions_to_boundary"])
        assert max(ins) + ins[max(ins)][0] == int(row["extent_end_exclusive"], 16)
        assert stop_text(ends) == row["boundary_rvas_and_instructions"]
        for example in row["example_rva_and_instruction"].split("|"):
            loc, text = example.split(" ", 1)
            _, op, arg = ins[int(loc, 16)]
            assert text == (op + " " + arg).strip()
        for field, op, suffix in [("add_dc_rvas", "add", ", 0xdc"), ("shl_3_rvas", "shl", ", 3")]:
            assert sorted(p for p, (_, o, t) in ins.items() if o == op and t.endswith(suffix)) == values(row[field])
        extent = {p + k for p, (n, _, _) in ins.items() for k in range(n)}
        assert used.isdisjoint(extent)
        used.update(extent)
    assert len(used) == 170288 and len(bodies) == len(stubs) == 658
    print("OK  658 distinct slots, stubs and bodies, all cited example instructions and first boundaries")


def check_regions():
    labels = table("03-names.csv")
    names = {int(r["rva"], 16): r["proposed_name_inference"] for r in labels}
    assert len(labels) == len(names) == len(set(names.values())) == 416
    regions, membership = {}, defaultdict(list)
    for row in table("03-regions.csv"):
        r = int(row["start_rva"], 16)
        ins, ends = walk(r)
        assert len(ins) == int(row["distinct_instructions"]) and stop_text(ends) == row["stop_sites"]
        calls = sorted((p, api.get(p, a)) for p, (_, op, a) in ins.items() if op == "call")
        assert len(calls) == int(row["call_count"])
        assert "|".join(h(p) + " " + t for p, t in calls) == row["call_sites_by_rva_not_sequence"]
        regions[r] = ins
        for p in functions.keys() & ins.keys():
            membership[p].append(r)
    assert len(regions) == 39 and len(membership) == 3746
    hubs = {}
    context = table("03-context.csv")
    assert len(context) == len({r["entry_rva"] for r in context}) == 5995
    for row in context:
        r = int(row["entry_rva"], 16)
        assert r in functions
        group = values(row["direct_graph_roots"])
        assert group == membership.get(r, [])
        assert row["root_labels_inference"] == "|".join(names[x] for x in group)
        if not row["setup_entry_rva"]:
            continue
        hub = int(row["setup_entry_rva"], 16)
        if hub not in hubs:
            assert pe.get_data(hub, 5) == b"\xe8\0\0\0\0"
            _, ends = walk(hub)
            assert list(ends.values()) == ["jmp qword ptr [rax]"]
            hubs[hub] = next(iter(ends))
        assert h(hubs[hub]) == row["indirect_stop_rva"]
        if r == hub:
            continue
        branch = int(row["direct_jump_rva"], 16)
        if row["continuation_rva"]:
            assert pe.get_data(r, 3) == b"\x58\x9d\x59"
            p, size, op, _ = one(r + 3)
            assert p + size == branch and api.get(p, op) == row["operation_or_import"]
            target = int(row["continuation_rva"], 16)
            assert one(branch)[2:] == ("jmp", hex(target))
            branch = int(row["continuation_jump_rva"], 16)
        else:
            target = r
        assert one(target)[2] == "pushfq" and one(branch)[2:] == ("jmp", hex(hub))
    assert len(hubs) == 22
    for p, target in [(0xA252DF, 0xA29670), (0xA723A4, 0xA2AE10), (0xC20B50, 0xA21020)]:
        assert one(p)[1:3] == (7, "lea")
        assert p + 7 + struct.unpack("<i", pe.get_data(p + 3, 4))[0] == target
    for r, ci in [(0xA21020, {0xA256AF, 0xA26912, 0xA26B30}), (0xA29670, {0xA2A9B3}), (0xA2AE10, set())]:
        pending, checked, found = [r], set(), set()
        while pending:
            x = pending.pop()
            if x in checked:
                continue
            checked.add(x)
            ins, ends = walk(x)
            assert all(v in ("ret", "int 0x29") for v in ends.values())
            for p, (_, op, arg) in ins.items():
                if op == "call" and p in api:
                    assert not api[p].startswith(("BCrypt", "ZwTerminateProcess"))
                    if api[p] == "CiValidateFileObject":
                        found.add(p)
                elif op == "call":
                    pending.append(int(arg, 16))
        assert found == ci
    obj = regions[0xA21020]
    assert obj[0xC2122B][1:] == obj[0xC21235][1:] == ("mov", "rax, qword ptr [r13 + 0x20]")
    assert obj[0xC2122F][1:] == ("mov", "dword ptr [rax], 1")
    assert obj[0xC21239][1:] == ("mov", "dword ptr [rax + 4], ecx")
    print("OK  416 proposals, 39 direct walks, 5,995 context rows, 3 callback graphs including direct helpers")


if __name__ == "__main__":
    functions = {int(r["entry_rva"], 16): r for r in table("01-functions.csv")}
    api = {}
    check_inputs()
    check_imports()
    check_slots()
    check_regions()
    for report in HERE.glob("*.md"):
        text = report.read_text(encoding="utf-8")
        assert text.count(chr(96) * 3) % 2 == 0
        for dest in re.findall(r"\]\(([^)]+)\)", text):
            assert (HERE / dest).is_file(), (report, dest)
    print("OK  report links and code fences. Semantic interpretations still require review.")
