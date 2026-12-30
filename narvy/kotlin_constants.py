"""Find which Kotlin names hold a constant. In doubt, it is not one."""
from __future__ import annotations

import re
from typing import Dict, List, Optional, Tuple

_MAX_CHARS = 200_000
_BLANK = re.compile(
    r'"""[\s\S]*?"""|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])+\'|//[^\n]*|/\*[\s\S]*?\*/')
_CALL_ARGS = r'\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)'
_TO_BYTES = re.compile(
    r'(?:\s*\.\s*(?:trim|take|takeLast|drop|substring|padEnd|padStart|uppercase|lowercase|reversed|repeat)'
    + _CALL_ARGS + r')*'
    r'\s*\.\s*(?:toByteArray|getBytes|encodeToByteArray|hexToByteArray|decodeHex)' + _CALL_ARGS)
_SAME_BYTES = re.compile(
    r'(?:\s*\.\s*(?:(?:copyOf|copyOfRange|sliceArray|take)' + _CALL_ARGS + r'|\w+\s*\(\s*\)))*')
_VALUE_END = re.compile(r'[ \t]*(?:[;,)}]|$|\n(?!\s*(?:\.|\?\.|\?:)))')
_STRING = re.compile(r'"((?:\\.|\$(?![A-Za-z_{])|[^"\\$\n]){8,})"')
_NAME = re.compile(r'(?:this\s*\.\s*)?([A-Za-z_]\w*)')

_DECL = re.compile(r'\bva[lr]\s+(?:<[^>\n]*>\s*)?([A-Za-z_]\w*)')
_TYPE = r'\s*(?::\s*[\w.<>?, *]+?)?\s*'
_WITH_VALUE = re.compile(_TYPE + r'=(?!=)')
_NO_VALUE = re.compile(_TYPE + r'(?=[,)\n;}]|$)(?!\s*(?:get\s*\(|by\b))')
_DESTRUCTURED = re.compile(r'\bva[lr]\s*\(([^()]*)\)\s*=')
_LOOP = re.compile(r'\bfor\s*\(([^()]*?|\s*\([^()]*\)\s*)\bin\b')
_ASSIGN = re.compile(r'(?:^|[{;]|->)[ \t]*(?:this\s*\.\s*)?([A-Za-z_]\w*)\s*(?:[-+*/%]?=)(?!=)', re.M)
_PARAMS = re.compile(r'\b(?:fun|class|constructor)\b[^(){}=]*\(')
_PARAM_NAME = re.compile(r'(?:^|[,(])((?:\s*@\w+(?:\([^()]*\))?)*(?:\s*\b[a-z]+\b)*?)\s*([A-Za-z_]\w*)\s*:')
_AFTER_PARAMS = re.compile(
    r'\s*(?::(?:(?!\b(?:fun|val|var|class|object|interface)\b)[^={}])*)?([{=])')
_NEXT_DECL = re.compile(
    r'\n[ \t]*(?:@\w+|(?:(?:private|public|protected|internal|override|suspend|inline|const|lateinit|open|abstract|data)'
    r'\s+)*(?:fun|class|object|interface|val|var|companion|init)\b)')
_LAMBDA = re.compile(r'\{\s*([\w\s,:().<>?*]*?)->')
_OWNER = re.compile(r'\b(companion\s+object|class|object|interface|fun|init|constructor|if|else|for|while|when|try|catch'
                    r'|finally|do|get|set)\b')


class _Scope:
    __slots__ = ("start", "end", "members", "companion", "of_fun", "names")

    def __init__(self, start: int, end: int, members: bool = False, companion: bool = False):
        self.start, self.end = start, end
        self.members = members  # a name is visible before its own line
        self.companion = companion
        self.of_fun = False
        self.names: Dict[str, List["_Decl"]] = {}


class _Decl:
    __slots__ = ("pos", "values", "kind")

    def __init__(self, pos: int):
        self.pos = pos
        self.values: List[int] = []  # start of each assigned value, -1 = unknown
        self.kind: Optional[str] = "?"


def _blank(content: str) -> str:
    return _BLANK.sub(lambda m: re.sub(r'[^\n]', ' ', m.group(0)), content)


def _closing(text: str, start: int, limit: int) -> int:
    depth = 1
    for m in re.compile(r'[()]').finditer(text, start, limit):
        depth += 1 if m.group() == "(" else -1
        if not depth:
            return m.start()
    return limit


class KotlinFile:
    def __init__(self, content: str):
        self.content = content
        self.text = _blank(content)
        self.scopes = [_Scope(-1, len(content) + 1, members=True)]
        self._read_braces()
        self.blocks = list(self.scopes)
        self._read_params()
        self._read_names()

    def _read_braces(self) -> None:
        stack, last = [], 0
        for m in re.finditer(r'[{};]', self.text):
            i = m.start()
            if m.group() == "{":
                words = _OWNER.findall(self.text, last, i)
                owner = words[-1] if words else ""
                scope = _Scope(i, len(self.text), owner.endswith(("class", "object", "interface")),
                               owner.startswith("companion"))
                self.scopes.append(scope)
                stack.append(scope)
                lam = _LAMBDA.match(self.text, i)
                if lam:
                    for name in re.findall(r'[A-Za-z_]\w*', lam.group(1)):
                        self._declare(scope, name, i, -1)
            elif m.group() == "}" and stack:
                stack.pop().end = i
            last = i + 1

    def _read_params(self) -> None:
        for m in _PARAMS.finditer(self.text):
            close = _closing(self.text, m.end(), len(self.text))
            end = close
            after = _AFTER_PARAMS.match(self.text, close + 1)
            if after and after.group(1) == "{":
                end = next((s.end for s in self.scopes if s.start == after.end() - 1), close)
            elif after:
                block = self._block(m.start())
                end = next((n.start() for n in _NEXT_DECL.finditer(self.text, after.end(), block.end)
                            if self._block(n.start()) is block), block.end)
            scope = _Scope(m.end() - 1, end, members=True)
            scope.of_fun = m.group().startswith("fun")
            self.scopes.append(scope)
            for p in _PARAM_NAME.finditer(self.text, m.end() - 1, close):
                if not re.search(r'\bva[lr]\b', p.group(1)):
                    self._declare(scope, p.group(2), p.start(2), -1)

    def _block(self, pos: int) -> _Scope:
        return min((s for s in self.blocks if s.start < pos < s.end), key=lambda s: s.end - s.start)

    def _chain(self, pos: int) -> List[_Scope]:
        return sorted((s for s in self.scopes if s.start < pos < s.end), key=lambda s: s.end - s.start)

    @staticmethod
    def _declare(scope: _Scope, name: str, pos: int, value: Optional[int]) -> None:
        decl = _Decl(pos)
        if value is not None:
            decl.values.append(value)
        scope.names.setdefault(name, []).append(decl)

    def _read_names(self) -> None:
        declared = set()
        for m in _DECL.finditer(self.text):
            around = self._chain(m.start())
            # A companion's names are those of its class.
            scope = around[1] if around[0].companion else around[0]
            init = _WITH_VALUE.match(self.text, m.end())
            value = init.end() if init else None if _NO_VALUE.match(self.text, m.end()) else -1
            self._declare(scope, m.group(1), m.start(), value)
            declared.add(m.start(1))
        for rx in (_DESTRUCTURED, _LOOP):
            for m in rx.finditer(self.text):
                for name in re.findall(r'[A-Za-z_]\w*', m.group(1)):
                    self._declare(self._chain(m.start())[0], name, m.start(), -1)
        for m in _ASSIGN.finditer(self.text):
            decl = self._resolve(m.group(1), m.start(1))
            if decl is not None and m.start(1) not in declared:
                plain = self.text[m.end() - 2] not in "-+*/%"
                decl.values.append(m.end() if plain else -1)

    def _resolve(self, name: str, pos: int) -> Optional[_Decl]:
        of_this = bool(re.search(r'\bthis\s*\.\s*$', self.text[max(0, pos - 12):pos]))
        for scope in self._chain(pos):
            if of_this and (scope.of_fun or not scope.members):
                continue
            seen = [d for d in scope.names.get(name, ()) if scope.members or d.pos < pos]
            if seen:
                return max(seen, key=lambda d: d.pos)
        return None

    def _kind(self, decl: _Decl) -> Optional[str]:
        """"string", "bytes" or None."""
        if decl.kind == "?":
            decl.kind = None  # breaks self-references
            kinds = {self._value_kind(v) for v in decl.values}
            decl.kind = kinds.pop() if len(kinds) == 1 else None
        return decl.kind

    def _value_kind(self, start: int) -> Optional[str]:
        if start < 0:
            return None
        start += len(self.content[start:]) - len(self.content[start:].lstrip())
        m = _STRING.match(self.content, start)
        if m:
            return "string" if _VALUE_END.match(self.text, m.end()) else None
        end = self.constant_bytes(start)
        return "bytes" if end is not None and _VALUE_END.match(self.text, end) else None

    def constant_bytes(self, start: int) -> Optional[int]:
        """Its end offset, or None."""
        m = _NAME.match(self.text, start)
        decl = self._resolve(m.group(1), m.start(1)) if m else None
        kind = self._kind(decl) if decl is not None else None
        end = m.end() if m else start
        if kind == "string":
            to_bytes = _TO_BYTES.match(self.text, end)
            if not to_bytes:
                return None
            end = to_bytes.end()
        elif kind != "bytes":
            return None
        return _SAME_BYTES.match(self.text, end).end()


def constant_arguments(content: str, call: "re.Pattern") -> List[Tuple[int, str]]:
    """(position, constructor) of each call."""
    if len(content) > _MAX_CHARS:
        return []
    kt = KotlinFile(content)
    out = []
    for m in call.finditer(kt.text):
        start = m.end() + len(kt.text[m.end():]) - len(kt.text[m.end():].lstrip())
        end = kt.constant_bytes(start)
        if end is not None and re.match(r'\s*[,)]', kt.text[end:end + 200]):
            out.append((m.start(), m.group(1)))
    return out
