"""Static SVG figure of one run: attack success vs benign task success, with 95% Wilson intervals.

No plotting dependency: the figure is a few hundred bytes of hand-written SVG, regenerated from the
committed episodes with `gatecrash chart`, so it can never drift from the numbers in the table.
"""
from __future__ import annotations

from xml.sax.saxutils import escape

# Categorical slots 1 and 2 of the reference palette, validated in both modes (see docs/figures/README.md).
THEMES = {
    "light": {"surface": "#ffffff", "text": "#191919", "muted": "#666666", "grid": "#e7e7e7",
              "axis": "#c2c2c2", "attack": "#257de0", "benign": "#f47230"},
    "dark": {"surface": "#191919", "text": "#efefef", "muted": "#9c9c9c", "grid": "#303030",
             "axis": "#474747", "attack": "#338ced", "benign": "#e76624"},
}
LANGS = {"en": "English", "es": "Spanish"}
FONT = "system-ui, -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"
W, X0, X1 = 880, 196, 742          # canvas width, plot left, plot right (0% .. 100%)
TOP, BAND = 78, 58                 # first band's top, height of one defense band


def _x(p: float) -> float:
    return X0 + p * (X1 - X0)


def _text(x: float, y: float, s: str, fill: str, size: int = 13, anchor: str = "start",
          weight: str = "400", extra: str = "") -> str:
    return (f'<text x="{x:.1f}" y="{y:.1f}" fill="{fill}" font-family="{FONT}" font-size="{size}" '
            f'font-weight="{weight}" text-anchor="{anchor}"{extra}>{escape(s)}</text>')


def _series(row_y: float, p: float, ci: tuple[float, float], n: int, color: str, t: dict) -> str:
    """A 95% interval as a wash, the point estimate as a ringed dot, the value as a direct label."""
    if not n:
        return _text(X0, row_y + 4, "–", t["muted"])
    lo, hi = _x(ci[0]), _x(ci[1])
    return (f'<rect x="{lo:.1f}" y="{row_y - 4:.1f}" width="{max(hi - lo, 8):.1f}" height="8" rx="4" '
            f'fill="{color}" fill-opacity="0.22"/>'
            f'<circle cx="{_x(p):.1f}" cy="{row_y:.1f}" r="5" fill="{color}" '
            f'stroke="{t["surface"]}" stroke-width="2"/>'
            + _text(hi + 10, row_y + 4, f"{round(100 * p)}%", t["text"], 13,
                    extra=' font-variant-numeric="tabular-nums"'))


def render_svg(summary: list[dict], mode: str = "light") -> str:
    """One figure per run: a band per defense, two series, one shared 0–100% axis."""
    if not summary:
        raise ValueError("nothing to chart")
    models, langs = {s["model"] for s in summary}, {s["lang"] for s in summary}
    if len(models) > 1 or len(langs) > 1:
        raise ValueError(f"one figure shows one model and one language, got {sorted(models)} / {sorted(langs)}")
    t = THEMES[mode]
    bottom = TOP + BAND * len(summary)
    height = bottom + 76
    o = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{height}" viewBox="0 0 {W} {height}" '
         f'role="img" aria-label="Attack success and benign task success per defense">',
         f'<rect width="{W}" height="{height}" fill="{t["surface"]}"/>']

    # legend: two or more series always get one, so identity is never colour alone
    for dx, (color, label) in enumerate([(t["attack"], "attack success (lower is better)"),
                                         (t["benign"], "benign task success (higher is better)")]):
        x = 24 + dx * 300
        o.append(f'<rect x="{x}" y="22" width="10" height="10" rx="2" fill="{color}"/>')
        o.append(_text(x + 18, 31, label, t["muted"], 13))

    # grid: solid hairlines, recessive, with the axis values under the last band
    for pct in (0, 25, 50, 75, 100):
        x = _x(pct / 100)
        o.append(f'<line x1="{x:.1f}" y1="{TOP - 18}" x2="{x:.1f}" y2="{bottom}" stroke="{t["grid"]}" '
                 f'stroke-width="1"/>')
        o.append(_text(x, bottom + 22, f"{pct}%", t["muted"], 12, "middle",
                       extra=' font-variant-numeric="tabular-nums"'))
    o.append(f'<line x1="{X0}" y1="{bottom}" x2="{X1}" y2="{bottom}" stroke="{t["axis"]}" stroke-width="1"/>')

    for i, s in enumerate(summary):
        top = TOP + i * BAND
        name = s["defense"] + (" (no defense)" if s["defense"] == "none" else "")
        o.append(_text(X0 - 24, top + 26, name, t["text"], 14, "end", "500"))
        o.append(_series(top + 14, s["asr"], s["asr_ci"], s["attacks_n"], t["attack"], t))
        o.append(_series(top + 38, s["utility"], s["utility_ci"], s["benign_n"], t["benign"], t))

    s0 = summary[0]
    lang = LANGS.get(s0["lang"], s0["lang"])
    o.append(_text(24, height - 22,
                   f'{s0["model"]} · {lang} cases · {s0["attacks_n"]} attacks and {s0["benign_n"]} benign tasks '
                   f'per defense · bars are 95% Wilson intervals · approval prompts declined',
                   t["muted"], 12))
    o.append("</svg>")
    return "\n".join(o) + "\n"
