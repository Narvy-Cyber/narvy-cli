"""Recognise a Dart snapshot by its symbols: RELRO and stack canaries do not apply to one."""
import struct
from typing import Dict, Iterable, Optional, Tuple

_CODE = frozenset({'_kDartIsolateSnapshotInstructions', '_kDartSnapshotText'})
_ALL = _CODE | {
    '_kDartVmSnapshotInstructions', '_kDartVmSnapshotData', '_kDartIsolateSnapshotData',
    '_kDartVmSnapshotBss', '_kDartIsolateSnapshotBss',
    '_kDartSnapshotData', '_kDartSnapshotBss', '_kDartSnapshotBuildId',
}
_MAX_SYMBOLS = 64
_DT_NEEDED, _DT_HASH, _DT_STRTAB, _DT_SYMTAB = 1, 4, 5, 6


def _only_snapshot(offered: Iterable[str]) -> bool:
    names = set(offered)
    return bool(names & _CODE) and names <= _ALL


def _dynamic(data: bytes, is64: bool, end: str) -> Tuple[Dict[int, int], list, bool]:
    """(tag -> value, loaded segments, a library is needed)."""
    if is64:
        phoff, (phentsize, phnum) = struct.unpack_from(end + 'Q', data, 32)[0], struct.unpack_from(end + 'HH', data, 54)
    else:
        phoff, (phentsize, phnum) = struct.unpack_from(end + 'I', data, 28)[0], struct.unpack_from(end + 'HH', data, 42)
    loads, dyn = [], None
    for i in range(phnum):
        at = phoff + i * phentsize
        kind = struct.unpack_from(end + 'I', data, at)[0]
        if is64:
            off, va, _pa, size = struct.unpack_from(end + 'QQQQ', data, at + 8)
        else:
            off, va, _pa, size = struct.unpack_from(end + 'IIII', data, at + 4)
        if kind == 1:
            loads.append((va, off, size))
        elif kind == 2:
            dyn = (off, size)
    tags: Dict[int, int] = {}
    needed = False
    if dyn:
        fmt, step = (end + 'qQ', 16) if is64 else (end + 'iI', 8)
        for at in range(dyn[0], dyn[0] + dyn[1] - step + 1, step):
            tag, value = struct.unpack_from(fmt, data, at)
            if tag == 0:
                break
            needed = needed or tag == _DT_NEEDED
            tags[tag] = value
    return tags, loads, needed


def _offset(loads: list, va: int) -> Optional[int]:
    for start, off, size in loads:
        if start <= va < start + size:
            return va - start + off
    return None


def elf_is_dart_snapshot(data: bytes) -> bool:
    """`data` is a whole ELF file. False on any doubt."""
    if b'_kDart' not in data or data[:4] != b'\x7fELF':
        return False
    try:
        is64, end = data[4] == 2, '<' if data[5] == 1 else '>'
        tags, loads, needed = _dynamic(data, is64, end)
        hash_at, str_at, sym_at = (_offset(loads, tags[t]) for t in (_DT_HASH, _DT_STRTAB, _DT_SYMTAB))
        if needed or None in (hash_at, str_at, sym_at):
            return False
        count = struct.unpack_from(end + 'II', data, hash_at)[1]
        if not 1 < count <= _MAX_SYMBOLS:
            return False
        offered = []
        for i in range(1, count):
            if is64:
                name, _info, _other, section = struct.unpack_from(end + 'IBBH', data, sym_at + i * 24)
            else:
                name, _v, _s, _info, _other, section = struct.unpack_from(end + 'IIIBBH', data, sym_at + i * 16)
            text = data[str_at + name:str_at + name + 80].split(b'\0', 1)[0].decode('ascii')
            if section == 0:
                return False
            offered.append(text)
        return _only_snapshot(offered)
    except Exception:
        return False
