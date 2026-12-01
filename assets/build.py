"""Generate the README artwork as light and dark SVGs.

    python assets/build.py

Every figure is drawn from real project data: the ranking chart reads
reports/prioritized_findings_01.json, and the sandbox and kill switch figures
use the verified results in docs/SANDBOX.md. Colors are role tokens per theme;
the tier ramp is a single warm hue, validated as an ordinal ramp against
GitHub's light (#ffffff) and dark (#0d1117) canvases.

Figures are laid out at 880 px wide, close to the width GitHub gives a README
image, so text renders at nearly its design size instead of being shrunk.
"""

from __future__ import annotations

import json
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "assets"
W = 880
FONT = (
    "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Helvetica Neue', Helvetica, Arial, sans-serif"
)
MONO = "ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, monospace"

THEMES = {
    "light": {
        "ink": "#1f2328",
        "ink2": "#59636e",
        "muted": "#818b98",
        "hair": "#d1d9e0",
        "grid": "#eaeef2",
        "panel": "#f6f8fa",
        # Critical, High, Medium, Low (darkest = most severe)
        "tier": ["#8a2a19", "#c2452a", "#e0764b", "#efa686"],
    },
    "dark": {
        "ink": "#f0f6fc",
        "ink2": "#9198a1",
        "muted": "#656c76",
        "hair": "#3d444d",
        "grid": "#21262d",
        "panel": "#151b23",
        "tier": ["#ff8a66", "#e2603c", "#b24a2f", "#87402f"],
    },
}
TIERS = ["Critical", "High", "Medium", "Low", "Needs more info"]


def t(x, y, text, *, size=13, fill, weight=400, anchor="start", family=FONT, ls=0):
    extra = f' letter-spacing="{ls}"' if ls else ""
    return (
        f'<text x="{x}" y="{y}" font-family="{family}" font-size="{size}" font-weight="{weight}"'
        f' fill="{fill}" text-anchor="{anchor}"{extra}>{escape(text)}</text>'
    )


def svg(height, body, label):
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{height}" '
        f'viewBox="0 0 {W} {height}" role="img" aria-label="{escape(label)}">'
        f"<title>{escape(label)}</title>{''.join(body)}</svg>\n"
    )


def tier_color(c, tier):
    return c["tier"][TIERS.index(tier)] if tier in TIERS[:4] else None


def arrow(b, x1, x2, y, color, width=1.5):
    b.append(
        f'<line x1="{x1}" y1="{y}" x2="{x2 - 1}" y2="{y}" stroke="{color}" stroke-width="{width}"/>'
    )
    b.append(
        f'<path d="M{x2 - 5},{y - 4} L{x2},{y} L{x2 - 5},{y + 4}" fill="none" stroke="{color}" '
        f'stroke-width="{width}" stroke-linecap="round" stroke-linejoin="round"/>'
    )


def dashed_dot(cx, cy, r, color):
    return (
        f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="none" stroke="{color}" stroke-width="1.5" '
        f'stroke-dasharray="2.4 2.2"/>'
    )


# --------------------------------------------------------------------------
# Hero: the real dataset, ten candidates sorted into tiers
# --------------------------------------------------------------------------


def hero(c):
    H = 318
    b = [
        t(48, 66, "AI-assisted penetration testing, agents 3 and 4", size=13, fill=c["ink2"]),
        t(46, 120, "Risk prioritization", size=42, weight=600, fill=c["ink"], ls=-1.2),
        t(46, 168, "and reporting agents", size=42, weight=600, fill=c["ink"], ls=-1.2),
        t(48, 214, "Approved findings in. A ranked, evidence-backed", size=16, fill=c["ink2"]),
        t(48, 238, "risk list and a leadership-ready draft report out.", size=16, fill=c["ink2"]),
    ]
    # Scatter order follows rank so the curves never cross. The two candidates
    # that were not approved stay behind, faded, with no path.
    scatter = {
        "F-001": (532, 58),
        "F-005": (574, 86),
        "F-009": (516, 108),
        "F-002": (552, 128),
        "F-003": (588, 158),
        "F-010": (526, 176),
        "F-008": (570, 198),
        "F-006": (540, 222),
        "F-004": (584, 244),
        "F-007": (522, 264),
    }
    rows = {
        "Critical": ["F-001"],
        "High": ["F-002", "F-005"],
        "Medium": ["F-010", "F-003"],
        "Low": ["F-006"],
        "Needs more info": ["F-007", "F-004"],
    }
    row_y = {tier: 70 + i * 44 for i, tier in enumerate(TIERS)}
    end_x = 742
    slots = {}
    for tier, ids in rows.items():
        for i, fid in enumerate(ids):
            slots[fid] = (end_x - i * 20, row_y[tier], tier)
    for fid, (sx, sy) in scatter.items():
        if fid in slots:
            tx, ty, _ = slots[fid]
            mid = (sx + tx) / 2 + 24
            b.append(
                f'<path d="M{sx + 5},{sy} C{mid},{sy} {mid},{ty} {tx - 9},{ty}" fill="none" '
                f'stroke="{c["hair"]}" stroke-width="1.2"/>'
            )
    for fid, (sx, sy) in scatter.items():
        opacity = 0.95 if fid in slots else 0.3
        b.append(f'<circle cx="{sx}" cy="{sy}" r="4" fill="{c["muted"]}" opacity="{opacity}"/>')
    for tx, ty, tier in slots.values():
        color = tier_color(c, tier)
        b.append(
            f'<circle cx="{tx}" cy="{ty}" r="6.5" fill="{color}"/>'
            if color
            else dashed_dot(tx, ty, 5.75, c["ink2"])
        )
    for tier, y in row_y.items():
        b.append(t(764, y + 4.5, tier, size=13, fill=c["ink2"]))
    b.append(
        t(
            510,
            298,
            "Sample engagement: 10 candidates, 8 ranked, 2 held back",
            size=12,
            fill=c["muted"],
        )
    )
    return svg(H, b, "Ten candidate findings sorted into risk tiers; two were not approved")


# --------------------------------------------------------------------------
# Pipeline
# --------------------------------------------------------------------------


def pipeline(c):
    H = 196
    stages = [
        ("Recon summary", "Agent 1", "agent", False),
        ("Classification", "Agent 2", "agent", False),
        ("Approval", "Human gate", "gate", False),
        ("Prioritization", "Agent 3", "agent", True),
        ("Reporting", "Agent 4", "agent", True),
        ("Sign-off", "Human gate", "gate", True),
    ]
    w, h, gap, y = 126, 66, 23, 70
    x0 = (W - (6 * w + 5 * gap)) / 2
    accent = c["tier"][1]
    xs = [x0 + i * (w + gap) for i in range(6)]
    left, right = xs[3], xs[5] + w
    b = [
        f'<path d="M{left},{y - 14} V{y - 24} H{right} V{y - 14}" fill="none" stroke="{accent}" '
        f'stroke-width="1.5"/>',
        t(
            (left + right) / 2,
            y - 34,
            "This repository",
            size=13,
            weight=600,
            fill=c["ink"],
            anchor="middle",
        ),
    ]
    for i, (title, caption, kind, ours) in enumerate(stages):
        x = xs[i]
        if kind == "agent":
            b.append(
                f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{c["panel"]}" '
                f'stroke="{accent if ours else c["hair"]}" stroke-width="{1.5 if ours else 1.2}"/>'
            )
        else:
            b.append(
                f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{h / 2}" fill="none" '
                f'stroke="{accent if ours else c["ink2"]}" stroke-width="1.5" stroke-dasharray="5 4"/>'
            )
        b.append(t(x + w / 2, y + 30, title, size=14, weight=600, fill=c["ink"], anchor="middle"))
        b.append(t(x + w / 2, y + 49, caption, size=12, fill=c["ink2"], anchor="middle"))
        if i < 5:
            arrow(b, x + w + 5, x + w + gap - 5, y + h / 2, c["muted"])
    b.append(
        t(
            x0,
            176,
            "Tools run only in the hardened sandbox. Each agent works in its own workspace, "
            "cleared after every run.",
            size=12,
            fill=c["ink2"],
        )
    )
    return svg(
        H,
        b,
        "Pipeline: recon, classification, human approval, prioritization, reporting, human sign-off",
    )


# --------------------------------------------------------------------------
# Ranking chart, read from the committed prioritized findings
# --------------------------------------------------------------------------

SHORT = {
    "F-001": "End-of-life MySQL on the payroll database",
    "F-005": "nginx in the CVE-2021-23017 range",
    "F-002": "SMB signing not required on the file server",
    "F-003": "Expired TLS certificate on the portal",
    "F-010": "Directory listing on /backup/",
    "F-006": "Printer with no open services",
    "F-004": "Remote Desktop may face the internet",
    "F-007": "OpenSSH version in a vulnerable range",
}


def findings(c):
    data = json.loads((ROOT / "reports" / "prioritized_findings_01.json").read_text("utf-8"))
    items = data["findings"]
    top, row_h, ox, unit, sep = 116, 50, 446, 32, 18
    n_graded = sum(1 for f in items if f["tier"] != "Needs more info")
    H = top + len(items) * row_h + sep + 58
    b = [
        t(16, 28, "Synthetic engagement 01", size=16, weight=600, fill=c["ink"]),
        t(
            16,
            50,
            "Eight approved findings ranked by the rubric. Two candidates were not approved.",
            size=13,
            fill=c["ink2"],
        ),
    ]
    lx, ly = 16, 84
    for i, tier in enumerate(TIERS[:4]):
        b.append(
            f'<rect x="{lx}" y="{ly - 9}" width="11" height="11" rx="3" fill="{c["tier"][i]}"/>'
        )
        b.append(t(lx + 17, ly, tier, size=12, fill=c["ink2"]))
        lx += 17 + len(tier) * 6.4 + 20
    b.append(
        f'<rect x="{lx}" y="{ly - 9}" width="20" height="11" rx="3" fill="none" stroke="{c["ink2"]}" '
        f'stroke-width="1.2" stroke-dasharray="3 2.5"/>'
    )
    b.append(t(lx + 26, ly, "Needs more info, if confirmed", size=12, fill=c["ink2"]))
    lx += 26 + 29 * 6.1 + 20
    b.append(
        f'<line x1="{lx + 2}" y1="{ly - 11}" x2="{lx + 2}" y2="{ly + 2}" stroke="{c["ink"]}" stroke-width="2"/>'
    )
    b.append(t(lx + 10, ly, "CVSS base score", size=12, fill=c["ink2"]))

    ys = [top + i * row_h + (sep if i >= n_graded else 0) + row_h / 2 for i in range(len(items))]
    g0, g1 = top - 4, ys[-1] + row_h / 2
    for v in range(0, 11, 2):
        x = ox + v * unit
        b.append(
            f'<line x1="{x}" y1="{g0}" x2="{x}" y2="{g1}" stroke="{c["grid"]}" stroke-width="1"/>'
        )
        b.append(t(x, g1 + 18, str(v), size=11, fill=c["muted"], anchor="middle"))
    b.append(
        t(
            ox + 5 * unit,
            g1 + 40,
            "Priority score: CVSS base plus the context adjustment",
            size=12,
            fill=c["ink2"],
            anchor="middle",
        )
    )
    sy = top + n_graded * row_h + sep / 2
    b.append(
        f'<line x1="16" y1="{sy}" x2="{W - 16}" y2="{sy}" stroke="{c["hair"]}" stroke-width="1"/>'
    )

    for f, cy in zip(items, ys, strict=True):
        color = tier_color(c, f["tier"])
        b.append(t(16, cy - 3, str(f["rank"]), size=13, fill=c["muted"]))
        b.append(t(38, cy - 3, SHORT[f["finding_id"]], size=14, fill=c["ink"]))
        mx = 42
        b.append(
            f'<circle cx="{mx}" cy="{cy + 13}" r="4" fill="{color}"/>'
            if color
            else dashed_dot(mx, cy + 13, 3.6, c["ink2"])
        )
        b.append(t(52, cy + 17, f"{f['finding_id']}   {f['tier']}", size=12, fill=c["ink2"]))

        score, base, bh = f["priority_score"], f["base_score"], 12
        if score is None:
            b.append(t(ox, cy + 4, "Not scored yet", size=12, fill=c["muted"]))
            continue
        wbar = score * unit
        if color is None:
            b.append(
                f'<rect x="{ox}" y="{cy - bh / 2}" width="{wbar}" height="{bh}" rx="4" fill="none" '
                f'stroke="{c["ink2"]}" stroke-width="1.2" stroke-dasharray="4 3"/>'
            )
            label = f"{score:.1f} if confirmed"
        else:
            if wbar > 0:
                r, y0, y1 = 4, cy - bh / 2, cy + bh / 2
                b.append(
                    f'<path d="M{ox},{y0} H{ox + wbar - r} Q{ox + wbar},{y0} {ox + wbar},{y0 + r} '
                    f'V{y1 - r} Q{ox + wbar},{y1} {ox + wbar - r},{y1} H{ox} Z" fill="{color}"/>'
                )
            label = f"{score:.1f}"
        if base is not None:
            bx = ox + base * unit
            b.append(
                f'<line x1="{bx}" y1="{cy - 10}" x2="{bx}" y2="{cy + 10}" stroke="{c["ink"]}" '
                f'stroke-width="2" stroke-linecap="round"/>'
            )
        b.append(
            t(
                ox + wbar + 10,
                cy + 4.5,
                label,
                size=12,
                weight=600 if color else 400,
                fill=c["ink"] if color else c["ink2"],
            )
        )
    return svg(H, b, "Ranking of the eight approved findings by priority score")


# --------------------------------------------------------------------------
# Sandbox
# --------------------------------------------------------------------------


def sandbox(c):
    H = 400
    accent = c["tier"][1]
    edge = 536  # outer network boundary: blocked paths are cut here
    b = []

    def box(x, y, w, h, layer, title, sub, *, dashed=False, fill="none"):
        dash = ' stroke-dasharray="6 5"' if dashed else ""
        b.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{fill}" '
            f'stroke="{c["hair"]}" stroke-width="1.2"{dash}/>'
        )
        b.append(t(x + 18, y + 24, layer, size=11, fill=c["muted"]))
        b.append(t(x + 18, y + 44, title, size=14, weight=600, fill=c["ink"]))
        b.append(t(x + 18, y + 62, sub, size=12, fill=c["ink2"]))

    box(
        16,
        16,
        edge - 16,
        368,
        "Layer 1",
        "Internal network",
        "No gateway, so there is no route out.",
    )
    box(
        36,
        98,
        336,
        266,
        "Layer 2",
        "netguard firewall",
        "Default deny. Allowlisted targets only.",
        dashed=True,
    )
    box(
        56,
        178,
        290,
        166,
        "Layer 3",
        "Executor",
        "No capabilities. Read-only root.",
        fill=c["panel"],
    )
    b.append(
        f'<rect x="74" y="258" width="164" height="68" rx="8" fill="none" stroke="{c["hair"]}" stroke-width="1.2"/>'
    )
    b.append(t(90, 284, "/workspace", size=13, weight=600, fill=c["ink"], family=MONO))
    b.append(t(90, 306, "Only writable mount", size=12, fill=c["ink2"]))

    b.append(
        f'<rect x="392" y="282" width="128" height="76" rx="10" fill="{c["panel"]}" stroke="{c["hair"]}" stroke-width="1.2"/>'
    )
    b.append(t(408, 302, "Allowed", size=11, fill=c["muted"]))
    b.append(t(408, 322, "Lab target", size=13, weight=600, fill=c["ink"]))
    b.append(t(408, 342, "10.66.0.20", size=12, fill=c["ink2"], family=MONO))
    arrow(b, 346, 386, 320, c["ink"])

    dests = [
        ("Internet", "1.1.1.1  8.8.8.8"),
        ("Cloud metadata", "169.254.169.254"),
        ("Docker host", "10.66.0.1  172.17.0.1"),
        ("Private ranges", "10/8  172.16/12  192.168/16"),
        ("DNS", "127.0.0.11  8.8.8.8:53"),
    ]
    for i, (name, detail) in enumerate(dests):
        y, ty = 196 + i * 11, 46 + i * 52
        b.append(
            f'<path d="M346,{y} C450,{y} 460,{ty} {edge - 10},{ty}" fill="none" '
            f'stroke="{c["hair"]}" stroke-width="1.2"/>'
        )
        b.append(
            f'<path d="M{edge - 5},{ty - 5} l10,10 m0,-10 l-10,10" stroke="{accent}" '
            f'stroke-width="2" stroke-linecap="round"/>'
        )
        b.append(
            f'<line x1="{edge + 12}" y1="{ty}" x2="{edge + 30}" y2="{ty}" stroke="{c["hair"]}" '
            f'stroke-width="1.2" stroke-dasharray="2 3.5"/>'
        )
        b.append(t(edge + 40, ty - 1, name, size=14, weight=600, fill=c["ink"]))
        b.append(t(edge + 40, ty + 17, detail, size=12, fill=c["ink2"], family=MONO))
        b.append(t(W - 16, ty - 1, "blocked", size=12, fill=c["ink2"], anchor="end"))
    b.append(
        t(edge + 40, 340, "24 of 24 checks pass inside the executor.", size=12, fill=c["ink2"])
    )
    b.append(
        t(edge + 40, 360, "Layer 2 also verified alone, layer 1 off.", size=12, fill=c["ink2"])
    )
    return svg(
        H, b, "Three sandbox layers; internet, metadata, host, private ranges and DNS are blocked"
    )


# --------------------------------------------------------------------------
# Kill switch
# --------------------------------------------------------------------------


def killswitch(c):
    H = 184
    accent = c["tier"][1]
    b = [
        t(14, 74, "989 ms", size=46, weight=600, fill=c["ink"], ls=-1.4),
        t(16, 104, "From riskreport kill to a clean host.", size=13, fill=c["ink2"]),
        t(16, 124, "3 containers and 1 network removed.", size=13, fill=c["ink2"]),
    ]
    steps = [
        ("Stop flag", "Checked before", "every step"),
        ("Containers", "Force-removed", "by session label"),
        ("Networks", "Session networks", "removed"),
        ("Orchestrator", "SIGTERM, never", "pid 0 or self"),
        ("Workspaces", "Run folders", "deleted"),
        ("Audit", "Event logged", "with timing"),
    ]
    x0, x1, ly = 318, 828, 44
    step = (x1 - x0) / (len(steps) - 1)
    b.append(
        f'<line x1="{x0}" y1="{ly}" x2="{x1}" y2="{ly}" stroke="{c["hair"]}" stroke-width="1.5"/>'
    )
    for i, (name, l1, l2) in enumerate(steps):
        x = x0 + i * step
        b.append(
            f'<circle cx="{x}" cy="{ly}" r="11" fill="{c["panel"]}" '
            f'stroke="{accent if i == 0 else c["hair"]}" stroke-width="1.5"/>'
        )
        b.append(t(x, ly + 4.5, str(i + 1), size=12, weight=600, fill=c["ink"], anchor="middle"))
        b.append(t(x, ly + 38, name, size=13, weight=600, fill=c["ink"], anchor="middle"))
        b.append(t(x, ly + 57, l1, size=12, fill=c["ink2"], anchor="middle"))
        b.append(t(x, ly + 73, l2, size=12, fill=c["ink2"], anchor="middle"))
    b.append(
        t(
            x0 - 46,
            166,
            "New sessions stay blocked until a named operator resets the switch.",
            size=12,
            fill=c["ink2"],
        )
    )
    return svg(H, b, "Kill switch: six steps, 989 milliseconds")


FIGURES = {
    "hero": hero,
    "pipeline": pipeline,
    "findings": findings,
    "sandbox": sandbox,
    "killswitch": killswitch,
}


def main() -> None:
    for name, draw in FIGURES.items():
        for mode, colors in THEMES.items():
            path = OUT / f"{name}-{mode}.svg"
            path.write_text(draw(colors), encoding="utf-8", newline="\n")
            print(f"wrote {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
