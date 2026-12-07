"""Vendored UI-kit component proofs.

The shadcn/ui chart component (``components/ui/chart.tsx``) is copied verbatim
into every project generated with it. Its ``ChartStyle`` renders a ``<style>``
through ``dangerouslySetInnerHTML`` whose body is built only from the
``THEMES`` constant and the developer's ``ChartConfig`` colours
(``--color-<key>: <color>;``). It is library code, not code the builder wrote,
and it is reported as Info.

The proof is deliberately narrow and fail-closed:
  * the path ends with ``components/ui/chart.tsx``;
  * the file holds exactly ONE ``dangerouslySetInnerHTML``, a few lines below
    the finding line, on a ``<style>`` element;
  * the ``THEMES`` constant, the ``colorConfig`` filter and the whole
    ``__html`` expression are the upstream code, compared after removing only
    whitespace, semicolons, trailing commas and quote style.
Any other edit (another value spliced in, a second sink, a comment inside the
expression) leaves the finding at its rule severity.
"""
from __future__ import annotations

import re
from typing import List, Optional

_CHART_PATH_RE = re.compile(r"(?:^|/)components/ui/chart\.tsx$", re.IGNORECASE)
_SINK = "dangerouslySetInnerHTML"

# Upstream shadcn/ui chart.tsx, normalised with _norm().
_THEMES_CANON = 'constTHEMES={light:"",dark:".dark"}asconst'
_COLOR_CONFIG_CANON = (
    "constcolorConfig=Object.entries(config).filter(([,config])=>config.theme||config.color)"
)
_HTML_CANON = (
    "__html:Object.entries(THEMES).map(([theme,prefix])=>`${prefix}[data-chart=${id}]{"
    "${colorConfig.map(([key,itemConfig])=>{constcolor=itemConfig.theme?.[themeaskeyof"
    "typeofitemConfig.theme]||itemConfig.colorreturncolor?`--color-${key}:${color}`:null})"
    '.join("\\n")}}`).join("\\n")'
)


def _norm(text: str) -> str:
    t = re.sub(r"\s+", "", text)
    t = t.replace(";", "").replace("'", '"')
    t = re.sub(r",(?=[)\]}]|$)", "", t)
    t = t.replace("([_,", "([,")
    return t


def _balanced(text: str, start: int) -> Optional[int]:
    """Index just past the brace closing the one at ``text[start]``."""
    depth = 0
    for i in range(start, len(text)):
        c = text[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
    return None


def _statement(text: str, head: str) -> Optional[str]:
    """``const <name> = ...`` up to the end of its line group (balanced parens)."""
    m = re.search(r"\bconst\s+" + re.escape(head) + r"\s*=", text)
    if not m:
        return None
    depth = 0
    i = m.end()
    while i < len(text):
        c = text[i]
        if c in "({[":
            depth += 1
        elif c in ")}]":
            depth -= 1
        elif c in ";\n" and depth == 0 and text[m.end():i].strip():
            # a newline inside "as const" continuation never happens upstream
            break
        i += 1
    return text[m.start():i]


def prove_shadcn_chart_style(rel_path: str, lines: Optional[List[str]],
                             idx: Optional[int]) -> Optional[str]:
    """Reason string when the finding is the upstream shadcn/ui ChartStyle sink."""
    if not rel_path or lines is None or idx is None:
        return None
    if not _CHART_PATH_RE.search(rel_path.replace("\\", "/")):
        return None
    text = "\n".join(lines)
    if text.count(_SINK) != 1:
        return None
    sink_line = next(i for i, ln in enumerate(lines) if _SINK in ln)
    if not (idx - 2 <= sink_line <= idx + 25):
        return None
    pos = text.index(_SINK)
    if not re.search(r"<style\s*$", text[max(0, pos - 40):pos]):
        return None
    m = re.compile(r"\s*=\s*\{").match(text, pos + len(_SINK))
    if not m:
        return None
    outer = m.end() - 1
    end = _balanced(text, outer)
    if end is None:
        return None
    body = text[outer + 1:end - 1].strip()
    if not (body.startswith("{") and body.endswith("}")):
        return None
    if _norm(body[1:-1]) != _HTML_CANON:
        return None
    themes = _statement(text, "THEMES")
    cc = _statement(text, "colorConfig")
    if not themes or _norm(themes) != _THEMES_CANON:
        return None
    if not cc or _norm(cc) != _COLOR_CONFIG_CANON:
        return None
    return ("Vendored shadcn/ui chart component (components/ui/chart.tsx): the <style> "
            "it renders is built only from the THEMES constant and the chart colour "
            "configuration. Library code, not application code.")
