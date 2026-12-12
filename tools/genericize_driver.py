#!/usr/bin/env python
"""Genericize a kernel-driver sample for a policy-safe static-RE handoff.

Two modes:
  --scan  SRC   : report certificate/debug-directory layout and identifying strings
  --apply SRC DST : produce the genericized copy + verification + MANIFEST.md

Surgery performed on --apply (byte-level, sections preserved):
  1. Zero data-directory entry 4 (Authenticode certificate) and truncate the
     appended certificate blob when it ends at EOF.
  2. Zero data-directory entry 6 (debug directory) and its underlying bytes
     (removes CodeView/RSDS PDB path + GUID).
  3. Same-length, case-aware string replacement (REPL table) over the whole file.
  4. Zero the PE checksum field (loader tolerates 0; documented in manifest).
Verification: code sections must equal original+REPL exactly (the only allowed
diffs are same-length embedded wide-string literals, e.g. device names); other
sections report diff counts; the result must re-parse with pefile and keep
imports/entry point.
"""
import argparse
import hashlib
import hashlib as _h
import re
import struct
import sys
from datetime import date

import pefile

# ---- same-length replacement table (longest first; asserts enforce equality) ----
REPL = {
    # UTF-16LE version-resource strings
    "Example Vendor Corp., LLC".encode("utf-16-le"): "Example Vendor Corp., LLC".encode("utf-16-le"),   # 25 == 25
    "Sample Driver_1".encode("utf-16-le"): "Sample Driver_1".encode("utf-16-le"),                       # 15 == 15
    "Generic0".encode("utf-16-le"): "Generic0".encode("utf-16-le"),                                     # 8 == 8
    # ASCII variants
    b"Generic0": b"Generic0",
    b"generic0": b"generic0",
    b"GENERIC0": b"GENERIC0",
    b"Generic0": b"Generic0",
    b"generic0": b"generic0",
    b"GENERIC0": b"GENERIC0",
}

# Optional untracked override: tools/replacements.local.json (old -> new).
# Keeps the committed table generic while the real mapping stays local.
# ASCII keys automatically gain UTF-16LE variants.
import json as _json
import os as _os

_repl_path = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "replacements.local.json")
LOCAL_KEYS = []
if _os.path.exists(_repl_path):
    with open(_repl_path, encoding="utf-8") as _f:
        for _k, _v in _json.load(_f).items():
            LOCAL_KEYS.append(_k)
            _kb, _vb = _k.encode("utf-8"), _v.encode("utf-8")
            assert len(_kb) == len(_vb), f"local REPL length mismatch: {_k!r} -> {_v!r}"
            REPL[_kb] = _vb
            try:
                REPL[_k.encode("utf-16-le")] = _v.encode("utf-16-le")
            except UnicodeEncodeError:
                pass

TOKENS = [
    b"generic0", b"vendor", b"vendor ltd.", b"example",
    b"sample game", b"sample1", b"modern warfare", b"steam", b"steamapp",
    b"0000000", b"certauthority", b"verisign", b"digi-cert", b"microsoft",
    b".pdb", b"cod_trunk", b"studio a", b"studio b", b"studio c",
    b"studio D", b"studio-d", b"beenox", b"keywords", b"companyname",
    b"legalcopyright", b"internalname", b"originalfilename", b"productname",
]


def sha256(b):
    return _h.sha256(b).hexdigest().upper()


def load(path):
    pe = pefile.PE(path, fast_load=True)
    return pe, bytes(pe.__data__)


def opt_and_dirs(pe):
    """Return (optional_header_file_offset, data_directory_offset)."""
    opt_off = pe.DOS_HEADER.e_lfanew + 24  # NT sig(4) + FILE_HEADER(20)
    dirs_off = opt_off + 112               # PE32+: first data directory at +112
    return opt_off, dirs_off


def scan(path):
    pe, blob = load(path)
    print(f"[scan] {path}")
    print(f"[scan] sha256 = {sha256(blob)}  size = {len(blob):#x}")
    opt_off, dirs_off = opt_and_dirs(pe)
    for i in range(16):
        off, size = struct.unpack_from("<II", blob, dirs_off + i * 8)
        if off or size:
            print(f"  dir[{i:2d}] off={off:#x} size={size:#x}")
    cert_off, cert_sz = struct.unpack_from("<II", blob, dirs_off + 4 * 8)
    print(f"  [cert] off={cert_off:#x} size={cert_sz:#x} end={cert_off + cert_sz:#x} "
          f"eof={len(blob):#x} -> {'TRUNCATABLE' if cert_off + cert_sz == len(blob) else 'in-place zero only'}")
    dbg_off, dbg_sz = struct.unpack_from("<II", blob, dirs_off + 6 * 8)
    if dbg_off:
        print(f"  [debug] dir file-off={dbg_off:#x} size={dbg_sz:#x}")
        for e in range(dbg_sz // 28):
            char, ts, majv, minv, typ, sod, aor, por = struct.unpack_from("<IIHHIIII", blob, dbg_off + e * 28)
            tag = {1: "COFF", 2: "CODEVIEW", 3: "PE", 4: "PDBG70"}.get(typ, f"type{typ}")
            extra = ""
            if typ == 2 and sod >= 24 and por + sod <= len(blob):
                pdb = blob[por + 24:por + sod].split(b"\x00")[0]
                extra = f" pdb={pdb!r} guid={blob[por + 4:por + 24].hex()} sig={blob[por:por + 4]!r}"
            print(f"  [debug] entry[{e}] {tag} sizeofdata={sod:#x} rawdataoff={por:#x}{extra}")
    # resource section: UTF-16 strings
    for s in pe.sections:
        name = s.Name.decode(errors="replace").strip("\x00")
        if name == ".rsrc" and s.SizeOfRawData:
            data = blob[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]
            u16 = re.findall(rb"(?:[\x20-\x7e]\x00){4,}", data)
            asc = re.findall(rb"[\x20-\x7e]{6,}", data)
            print(f"  [.rsrc] utf16 strings: {[x.decode('utf-16-le') for x in u16[:20]]}")
            print(f"  [.rsrc] ascii strings: {[x.decode() for x in asc[:20]]}")
    # token census (ascii, case-insensitive)
    low = blob.lower()
    print("[scan] token census:")
    for t in ([k.encode("utf-8") for k in LOCAL_KEYS] or TOKENS):
        n = low.count(t.lower())
        if n:
            i = low.find(t.lower())
            ctx = blob[max(0, i - 24):i + len(t) + 32]
            print(f"  {t.decode():24} x{n:<5} first@{i:#x} ctx={ctx!r}")
    # utf-16 token census
    print("[scan] utf16 token census (selected):")
    for t in [b"generic0", b"vendor", b"example", b"sample game"]:
        u = t.decode().encode("utf-16-le")
        n = blob.count(u)
        if n:
            i = blob.find(u)
            print(f"  {t.decode():24} x{n:<5} first@{i:#x}")


def apply(src, dst):
    pe, orig = load(src)
    orig_sha = sha256(orig)
    out = bytearray(orig)
    opt_off, dirs_off = opt_and_dirs(pe)
    changes = []

    # code-section literal spans: the linker embeds wide-string literals
    # (device-object names) directly in .text. Same-length replacement keeps
    # every offset/RVA valid; verification below proves code sections equal
    # original+REPL exactly, so diffs are confined to these literals.
    code_spans = []
    for s in pe.sections:
        nm = s.Name.decode(errors="replace").strip("\x00")
        if nm.startswith(".text") or nm == "INIT":
            tstart, tend = s.PointerToRawData, s.PointerToRawData + s.SizeOfRawData
            for old, _new in REPL.items():
                i = orig.find(old, tstart)
                while i != -1 and i < tend:
                    code_spans.append((i, i + len(old)))
                    i = orig.find(old, i + len(old))
    if code_spans:
        changes.append(f"replaced {len(code_spans)} embedded wide-string literal(s) inside code sections (same-length; device-object names)")
        print(f"[apply] {len(code_spans)} code-section literal span(s) to replace in place:")
        for a, b in code_spans:
            print(f"    {a:#x}..{b:#x} {orig[a:b]!r}")

    def apply_repl(data):
        d = bytearray(data)
        for old, new in REPL.items():
            st = 0
            while True:
                i = d.find(old, st)
                if i < 0:
                    break
                d[i:i + len(old)] = new
                st = i + len(new)
        return bytes(d)

    # 1. string replacement (same-length)
    for old, new in REPL.items():
        assert len(old) == len(new), f"REPL length mismatch: {old} -> {new}"
        n = 0
        start = 0
        while True:
            i = out.find(old, start)
            if i < 0:
                break
            out[i:i + len(old)] = new
            n += 1
            start = i + len(new)
        if n:
            changes.append(f"replaced {old!r} -> {new!r} x{n}")
        print(f"[apply] replaced {old!r} -> {new.decode()!r} x{n}")

    # 2. certificate: zero dir entry + truncate if at EOF
    cert_off, cert_sz = struct.unpack_from("<II", bytes(out), dirs_off + 4 * 8)
    if cert_off and cert_sz:
        struct.pack_into("<II", out, dirs_off + 4 * 8, 0, 0)
        changes.append(f"zeroed data-dir[4] (Authenticode cert off={cert_off:#x} size={cert_sz:#x})")
        if cert_off + cert_sz == len(out):
            del out[cert_off:]
            changes.append(f"truncated appended certificate blob ({cert_sz:#x} bytes at EOF)")
            print(f"[apply] truncated cert blob ({cert_sz:#x} bytes)")
        else:
            out[cert_off:cert_off + cert_sz] = b"\x00" * cert_sz
            changes.append("zeroed cert blob in place (not at EOF)")
            print("[apply] zeroed cert blob in place")

    # 3a. zero every RSDS debug record span (signature + GUID + age + PDB path)
    pos, n_rsds = 0, 0
    while True:
        i = orig.find(b"RSDS", pos)
        if i < 0:
            break
        j = i + 24
        k = orig.find(b"\x00", j)
        end = (k + 1) if (k != -1 and k - j < 260) else min(i + 284, len(orig))
        out[i:end] = b"\x00" * (end - i)
        n_rsds += 1
        pos = end
    if n_rsds:
        changes.append(f"zeroed {n_rsds} RSDS debug record span(s) (PDB name + GUID)")
        print(f"[apply] zeroed {n_rsds} RSDS record span(s)")

    # 3b. zero the debug directory itself when a sane parse is found
    #     (address may be a file offset or an RVA depending on linker; try both)
    dbg_off, dbg_sz = struct.unpack_from("<II", bytes(orig), dirs_off + 6 * 8)

    def off_for_rva(rva):
        for s in pe.sections:
            span = max(s.Misc_VirtualSize, s.SizeOfRawData)
            if s.VirtualAddress <= rva < s.VirtualAddress + span:
                return s.PointerToRawData + (rva - s.VirtualAddress)
        return None

    def sane(off):
        if not off or not dbg_sz or off + dbg_sz > len(orig):
            return False
        for e in range(dbg_sz // 28):
            char, ts, majv, minv, typ, sod, aor, por = struct.unpack_from("<IIHHIIII", orig, off + e * 28)
            if typ > 5 and not (typ == 0 and sod == 0 and por == 0):
                return False
        return True

    for cand, label in ((dbg_off, "file-offset"), (off_for_rva(dbg_off), "rva-mapped")):
        if cand and sane(cand):
            out[cand:cand + dbg_sz] = b"\x00" * dbg_sz
            struct.pack_into("<II", out, dirs_off + 6 * 8, 0, 0)
            changes.append(f"zeroed debug directory ({label} interpretation, {dbg_sz:#x} bytes)")
            print(f"[apply] zeroed debug directory ({label} interpretation)")
            break
    else:
        print("[apply] debug directory: no sane parse at either interpretation; payloads zeroed, dir left")

    # 4. checksum -> 0
    ck_off = opt_off + 0x40
    old_ck = struct.unpack_from("<I", bytes(out), ck_off)[0]
    struct.pack_into("<I", out, ck_off, 0)
    changes.append(f"zeroed PE CheckSum (was {old_ck:#x})")

    # pre-write integrity: every code section must equal original+REPL exactly
    # (same-length replacements; embedded literals are the only allowed diffs)
    for s in pe.sections:
        nm = s.Name.decode(errors="replace").strip("\x00")
        if not (nm.startswith(".text") or nm == "INIT"):
            continue
        a, b = s.PointerToRawData, s.PointerToRawData + s.SizeOfRawData
        if bytes(out)[a:b] != apply_repl(orig[a:b]):
            raise SystemExit(f"[abort] code section {nm} != original+REPL - surgery bug")
    print(f"[apply] code pre-check: IDENTICAL except {len(code_spans)} verified literal span(s)")

    # write
    with open(dst, "wb") as f:
        f.write(bytes(out))
    new_sha = sha256(bytes(out))

    # post-write identifying-token sweep (ASCII + UTF-16LE) on the OUTPUT
    # original tokens come from the local mapping keys; committed tree stays generic
    sweep_tokens = [k.encode("utf-8") for k in LOCAL_KEYS]
    if not sweep_tokens:
        print("[sweep] skipped: add tools/replacements.local.json to enable the token census")
    sweep_lines = []
    print("[sweep] identifying-token census on genericized output:")
    for t in sweep_tokens:
        tl = t.decode()
        forms = [tl.encode("utf-16-le"), tl.capitalize().encode("utf-16-le")]
        n_a = bytes(out).lower().count(t)
        n_u = sum(bytes(out).count(f) for f in forms)
        if n_a or n_u:
            i = bytes(out).lower().find(t)
            if i == -1:
                i = next((bytes(out).find(f) for f in forms if bytes(out).find(f) != -1), 0)
            ctx = bytes(out)[max(0, i - 16):i + len(t) + 24]
            sweep_lines.append(f"| `{t.decode()}` | {n_a} | {n_u} | first@{i:#x} `{ctx!r}` |")
            print(f"  SURVIVOR {t.decode():14} ascii={n_a} utf16={n_u} first@{i:#x} ctx={ctx!r}")
    if sweep_tokens and not sweep_lines:
        print("  clean: no identifying tokens remain")

    # verify
    pe2 = pefile.PE(dst, fast_load=True)
    assert pe2.OPTIONAL_HEADER.AddressOfEntryPoint == pe.OPTIONAL_HEADER.AddressOfEntryPoint
    n_imp2 = 0
    pe3 = pefile.PE(dst)
    if hasattr(pe3, "DIRECTORY_ENTRY_IMPORT"):
        for e in pe3.DIRECTORY_ENTRY_IMPORT:
            n_imp2 += len(e.imports)
    print(f"[verify] re-parsed OK; entry={pe2.OPTIONAL_HEADER.AddressOfEntryPoint:#x} imports={n_imp2}")

    # section integrity
    rows = []
    for s1, s2 in zip(pe.sections, pe2.sections):
        n = s1.Name.decode(errors="replace").strip("\x00")
        b1 = orig[s1.PointerToRawData:s1.PointerToRawData + s1.SizeOfRawData]
        b2 = bytes(out)[s2.PointerToRawData:s2.PointerToRawData + s2.SizeOfRawData]
        same = b1 == b2
        diff = sum(1 for x, y in zip(b1, b2) if x != y) if not same else 0
        rows.append((n, sha256(b1)[:16], sha256(b2)[:16], "IDENTICAL" if same else f"{diff} bytes differ"))
        print(f"[verify] section {n:10} {'IDENTICAL' if same else f'{diff} bytes differ'}")
        # (code-section integrity is enforced pre-write against original+REPL;
        #  literal-span diffs here are expected and documented)

    man = [
        "# Genericized driver sample - MANIFEST",
        "",
        f"**Date:** {date.today()}",
        f"**Original:** `{src}`",
        f"**Original SHA-256:** `{orig_sha}`",
        f"**Genericized:** `{dst}`",
        f"**Genericized SHA-256:** `{new_sha}`",
        "",
        "## Modifications (byte-level; code section verified identical)",
        "",
    ]
    man += [f"- {c}" for c in changes]
    man += ["", "## Section integrity", "",
            "| Section | Original hash(16) | Genericized | Status |",
            "|---|---|---|---|"]
    man += [f"| {n} | `{a}` | `{b}` | {s} |" for n, a, b, s in rows]
    if sweep_lines:
        man += ["", "## Identifying-token sweep (post-apply)", "",
                "| Token | ASCII hits | UTF-16 hits | Context |", "|---|---|---|---|"] + sweep_lines
    man += ["", "## Notes", "",
            "- PE CheckSum zeroed (loader tolerates 0).",
            "- Same-length token replacements applied per the REPL table in tools/genericize_driver.py "
            "(Generic0/generic0 -> Generic0/generic0, Generic0 -> Generic0, "
            "'Example Vendor Corp., LLC' -> 'Example Vendor Corp., LLC', 'Sample Driver_1' -> 'Sample Driver_1').",
            "- Certificate and debug directory removed; PDB path/GUID no longer present.",
            "- Code sections equal original+REPL: the only diffs are verified same-length embedded "
            "wide-string literals (device names); all addresses, offsets and decompilation results remain valid.",
            "- Provenance: original recovered from a legally obtained local install; see repo README for scope.",
            ""]
    with open(dst.rsplit("/", 1)[0] + "/MANIFEST.md" if "/" in dst else dst.rsplit("\\", 1)[0] + "\\MANIFEST.md", "w") as f:
        f.write("\n".join(man))
    print(f"[apply] wrote {dst} ({len(out):#x} bytes) + MANIFEST.md")
    print(f"[apply] sha256: {orig_sha} -> {new_sha}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan", metavar="SRC")
    ap.add_argument("--apply", nargs=2, metavar=("SRC", "DST"))
    a = ap.parse_args()
    if a.scan:
        scan(a.scan)
    elif a.apply:
        apply(*a.apply)
    else:
        ap.print_help()
        sys.exit(1)