"""A Dart library has no C code: stack canary and RELRO do not apply to it."""
import struct
import zipfile

import pytest

from narvy import native_hardening as nh
from narvy.dart_snapshot import elf_is_dart_snapshot

pytestmark = pytest.mark.skipif(not nh.BINPARSE_AVAILABLE, reason="needs the binary parser")

TWO = ['_kDartVmSnapshotInstructions', '_kDartIsolateSnapshotInstructions',
       '_kDartVmSnapshotData', '_kDartIsolateSnapshotData', '_kDartSnapshotBuildId']
ONE = ['_kDartSnapshotText', '_kDartSnapshotData', '_kDartSnapshotBuildId']


def make_elf(offered, taken=(), needed=False, bits=64, stack=6, text=b''):
    """A shared library as the loader reads it: segments, dynamic table, symbols."""
    names, strings = [], b'\0'
    for n in [*offered, *taken]:
        names.append(len(strings))
        strings += n.encode() + b'\0'
    sixty = bits == 64
    syms = b'\0' * (24 if sixty else 16)
    for i, at in enumerate(names):
        sec = 1 if i < len(offered) else 0
        syms += (struct.pack('<IBBHQQ', at, 0x12, 0, sec, 64 * sec, 8) if sixty
                 else struct.pack('<IIIBBH', at, 64 * sec, 8, 0x12, 0, sec))
    table = struct.pack('<II', 1, len(names) + 1) + b'\0' * (4 * (len(names) + 2))
    head, ph = (64, 56) if sixty else (52, 32)
    at = head + 3 * ph
    sym_at, hash_at = at, at + len(syms)
    str_at = hash_at + len(table)
    dyn_at = str_at + len(strings)
    word = '<qQ' if sixty else '<iI'
    dyn = b''.join(struct.pack(word, *t) for t in
                   ([(1, 1)] if needed else []) + [(4, hash_at), (5, str_at), (6, sym_at), (0, 0)])
    total = dyn_at + len(dyn) + len(text)

    def seg(kind, flags, off, size):
        if sixty:
            return struct.pack('<IIQQQQQQ', kind, flags, off, off, off, size, size, 8)
        return struct.pack('<IIIIIIII', kind, off, off, off, size, size, flags, 8)

    ident = b'\x7fELF' + bytes([2 if sixty else 1, 1, 1]) + b'\0' * 9
    if sixty:
        header = ident + struct.pack('<HHIQQQIHHHHHH', 3, 183, 1, 0, head, 0, 0, head, ph, 3, 64, 0, 0)
    else:
        header = ident + struct.pack('<HHIIIIIHHHHHH', 3, 40, 1, 0, head, 0, 0, head, ph, 3, 40, 0, 0)
    segs = seg(1, 5, 0, total) + seg(2, 6, dyn_at, len(dyn)) + seg(0x6474e551, stack, 0, 0)
    return header + segs + syms + table + strings + dyn + text


def _found(tmp_path, data, name="libapp.so"):
    apk = tmp_path / "a.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr(f"lib/arm64-v8a/{name}", data)
    findings, _rules, stats = nh.scan(str(apk))
    return [(f["rule_id"], f["severity"]) for f in findings], stats["dart_aot_libs"]


@pytest.mark.parametrize('bits', [64, 32])
@pytest.mark.parametrize('names', [TWO, ONE])
def test_dart_snapshot_has_no_c_hardening_advice(tmp_path, names, bits):
    assert _found(tmp_path, make_elf(names, bits=bits), "libother.so") == ([], ["lib/arm64-v8a/libother.so"])


def test_dart_snapshot_keeps_the_executable_stack_finding(tmp_path):
    assert _found(tmp_path, make_elf(TWO, stack=7))[0] == [("AND-BIN-001", "MEDIUM")]


REAL = {
    'c_library_named_like_the_snapshot': make_elf(['Java_a_b_c'], ['strcpy'], True),
    'c_library_holding_the_name_as_text': make_elf(['Java_a_b_c'], text=b'\0_kDartIsolateSnapshotInstructions\0'),
    'snapshot_symbols_and_a_c_function': make_elf(TWO + ['Java_a_b_c']),
    'snapshot_symbols_and_an_import': make_elf(TWO, ['strcpy']),
    'snapshot_symbols_and_a_needed_library': make_elf(TWO, needed=True),
    'looks_the_snapshot_up': make_elf(['InitDart'], ['_kDartIsolateSnapshotInstructions']),
    'data_without_code': make_elf(['_kDartIsolateSnapshotData']),
    'a_name_that_only_starts_the_same': make_elf(['_kDartSnapshotTextReader']),
    'no_symbol': make_elf([], text=b'_kDartSnapshotText'),
}


@pytest.mark.parametrize('case', sorted(REAL))
def test_other_libraries_keep_their_findings(tmp_path, case):
    found, dart = _found(tmp_path, REAL[case])
    assert ("AND-BIN-003", "MEDIUM") in found and ("AND-BIN-004", "MEDIUM") in found and dart == []


def test_damaged_file_proves_nothing():
    whole = make_elf(TWO)
    assert elf_is_dart_snapshot(whole)
    assert not any(elf_is_dart_snapshot(whole[:n]) for n in range(0, len(whole) - 20, 7))
    assert not elf_is_dart_snapshot(b'_kDartSnapshotText')
