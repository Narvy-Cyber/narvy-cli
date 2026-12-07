"""shadcn/ui chart component -> INFO (same decision as the narvy.io source scan).

Only the upstream ChartStyle sink in components/ui/chart.tsx is downgraded.
Every KEEP case below must stay at its rule severity. Fixtures are synthetic
reproductions of the upstream component shape.
"""
import os

import pytest

from narvy.vendored_ui_component import prove_shadcn_chart_style
from narvy.web.source_analyzer import route_vendored_ui_components

RID = "react-dangerously-set-innerhtml"

CHART = '''import * as React from "react"
import * as RechartsPrimitive from "recharts"

// Format: { THEME_NAME: CSS_SELECTOR }
const THEMES = { light: "", dark: ".dark" } as const

export type ChartConfig = {
  [k in string]: {
    label?: React.ReactNode
  } & (
    | { color?: string; theme?: never }
    | { color?: never; theme: Record<keyof typeof THEMES, string> }
  )
}

const ChartStyle = ({ id, config }: { id: string; config: ChartConfig }) => {
  const colorConfig = Object.entries(config).filter(
    ([_, config]) => config.theme || config.color
  )

  if (!colorConfig.length) {
    return null
  }

  return (
    <style
      dangerouslySetInnerHTML={{
        __html: Object.entries(THEMES)
          .map(
            ([theme, prefix]) => `
${prefix} [data-chart=${id}] {
${colorConfig
  .map(([key, itemConfig]) => {
    const color =
      itemConfig.theme?.[theme as keyof typeof itemConfig.theme] ||
      itemConfig.color
    return color ? `  --color-${key}: ${color};` : null
  })
  .join("\\n")}
}
`
          )
          .join("\\n"),
      }}
    />
  )
}

export { ChartStyle }
'''

# Same component, prettier "semicolons + one-line" formatting (seen in the wild).
CHART_SEMI = '''const THEMES = { light: "", dark: ".dark" } as const;

const ChartStyle = ({ id, config }: { id: string; config: ChartConfig }) => {
  const colorConfig = Object.entries(config).filter(([, config]) => config.theme || config.color);

  if (!colorConfig.length) {
    return null;
  }

  return (
    <style
      dangerouslySetInnerHTML={{
        __html: Object.entries(THEMES)
          .map(
            ([theme, prefix]) => `
${prefix} [data-chart=${id}] {
${colorConfig
  .map(([key, itemConfig]) => {
    const color = itemConfig.theme?.[theme as keyof typeof itemConfig.theme] || itemConfig.color;
    return color ? `  --color-${key}: ${color};` : null;
  })
  .join("\\n")}
}
`,
          )
          .join("\\n"),
      }}
    />
  );
};
'''

APP = 'import { ChartStyle } from "@/components/ui/chart"\nimport Bio from "./components/Bio"\nimport Chart from "./components/Chart"\nexport default () => null\n'


def _w(root, rel, text):
    p = os.path.join(str(root), rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)
    return p


def _finding(root, rel, text, sev="HIGH"):
    _w(root, "src/App.tsx", APP)
    p = _w(root, rel, text)
    line = next(i for i, ln in enumerate(open(p, encoding="utf-8"), 1)
                if "dangerouslySetInnerHTML" in ln)
    f = {"rule_id": RID, "severity": sev, "file_path": rel, "line": line - 2,
         "details": {"description": "dangerouslySetInnerHTML with an unsanitized value"}}
    route_vendored_ui_components([f], str(root))
    return f


class TestRouted:
    def test_upstream_chart_is_info(self, tmp_path):
        f = _finding(tmp_path, "src/components/ui/chart.tsx", CHART)
        assert f["severity"] == "INFO"
        assert f["original_severity"] == "HIGH"
        assert "shadcn/ui" in f["severity_reason_text"]
        assert "shadcn/ui" in f["details"]["description"]

    def test_semicolon_formatting_is_info(self, tmp_path):
        f = _finding(tmp_path, "src/views/components/ui/chart.tsx", CHART_SEMI)
        assert f["severity"] == "INFO"

    def test_idempotent(self, tmp_path):
        f = _finding(tmp_path, "src/components/ui/chart.tsx", CHART)
        desc = f["details"]["description"]
        assert route_vendored_ui_components([f], str(tmp_path)) == 0
        assert f["severity"] == "INFO" and f["details"]["description"] == desc


class TestKept:
    def test_user_data_in_other_file_stays_high(self, tmp_path):
        bio = ('export default function Bio({ user }) {\n'
               '  return (\n'
               '    <div dangerouslySetInnerHTML={{ __html: user.bio }} />\n'
               '  )\n}\n')
        f = _finding(tmp_path, "src/components/Bio.tsx", bio)
        assert f["severity"] == "HIGH"

    def test_upstream_shape_at_other_path_stays_high(self, tmp_path):
        f = _finding(tmp_path, "src/components/Chart.tsx", CHART.replace("ui/chart", "Chart"))
        assert f["severity"] == "HIGH"

    @pytest.mark.parametrize("mutate", [
        # another value spliced into the generated CSS
        lambda s: s.replace("--color-${key}: ${color};", "--color-${key}: ${color}; ${window.location.hash}"),
        # __html replaced by a prop
        lambda s: s.replace("__html: Object.entries(THEMES)", "__html: props.html + Object.entries(THEMES)"),
        # THEMES no longer a constant
        lambda s: s.replace('const THEMES = { light: "", dark: ".dark" } as const',
                            'const THEMES = { light: "", dark: new URLSearchParams(location.search).get("t") } as const'),
        # colorConfig built from something else
        lambda s: s.replace("Object.entries(config).filter(", "Object.entries(window.__cfg).filter("),
        # a second sink in the same chart.tsx
        lambda s: s.replace("export { ChartStyle }",
                            "export const Raw = ({ html }) => <div dangerouslySetInnerHTML={{ __html: html }} />\n"
                            "export { ChartStyle }"),
        # style swapped for a div
        lambda s: s.replace("<style\n      dangerously", "<div\n      dangerously"),
    ])
    def test_modified_chart_stays_high(self, tmp_path, mutate):
        src = mutate(CHART)
        assert src != CHART
        f = _finding(tmp_path, "src/components/ui/chart.tsx", src)
        assert f["severity"] == "HIGH", f.get("severity_reason_text")


def test_proof_needs_file_lines():
    assert prove_shadcn_chart_style("src/components/ui/chart.tsx", None, None) is None
