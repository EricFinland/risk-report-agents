"""Generate the README artwork as light and dark SVGs.

    python assets/build.py

Every figure is drawn from real project data: the ranking chart reads
reports/prioritized_findings_01.json, and the sandbox and kill switch figures
use the verified results in docs/SANDBOX.md. Colors are role tokens per theme;
the tier ramp is a single warm hue, validated as an ordinal ramp against
GitHub's light (#ffffff) and dark (#0d1117) canvases.
"""

from __future__ import annotations

import json
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "assets"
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


def t(x, y, text, *, size=14, fill, weight=400, anchor="start", family=FONT, ls=0, opacity=1):
    extra = f' letter-spacing="{ls}"' if ls else ""
    extra += f' opacity="{opacity}"' if opacity != 1 else ""
    return (
        f'<text x="{x}" y="{y}" font-family="{family}" font-size="{size}" font-weight="{weight}"'
        f' fill="{fill}" text-anchor="{anchor}"{extra}>{escape(text)}</text>'
    )


def svg(width, height, body, label):
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" role="img" aria-label="{escape(label)}">'
        f"<title>{escape(label)}</title>{''.join(body)}</svg>\n"
    )


def tier_color(c, tier):
    return c["tier"][TIERS.index(tier)] if tier in TIERS[:4] else None


# --------------------------------------------------------------------------
# Hero: ten candidate findings sorted into tiers (the real dataset)
# --------------------------------------------------------------------------


def hero(c):
    W, H = 1280, 400
    b = []
    b.append(t(72, 92, "AI-assisted penetration testing, agents 3 and 4", size=15, fill=c["ink2"]))
    b.append(t(70, 160, "Risk prioritization", size=56, weight=600, fill=c["ink"], ls=-1.6))
    b.append(t(70, 224, "and reporting agents", size=56, weight=600, fill=c["ink"], ls=-1.6))
    b.append(
        t(
            72,
            282,
            "Approved findings in. A ranked, evidence-backed risk list",
            size=19,
            fill=c["ink2"],
        )
    )
    b.append(t(72, 310, "and a leadership-ready draft report out.", size=19, fill=c["ink2"]))

    # The real dataset: ten candidates (left) sorted into tiers (right). Scatter
    # order follows rank so the curves never cross; the two candidates that were
    # not approved stay behind, faded, with no path.
    scatter = {
        "F-001": (764, 84),
        "F-005": (816, 118),
        "F-009": (742, 146),
        "F-002": (790, 172),
        "F-003": (834, 208),
        "F-010": (756, 232),
        "F-008": (810, 258),
        "F-006": (774, 288),
        "F-004": (830, 316),
        "F-007": (752, 340),
    }
    rows = {
        "Critical": ["F-001"],
        "High": ["F-002", "F-005"],
        "Medium": ["F-010", "F-003"],
        "Low": ["F-006"],
        "Needs more info": ["F-007", "F-004"],
    }
    row_y = {tier: 96 + i * 54 for i, tier in enumerate(TIERS)}
    end_x = 1086
    slots = {}
    for tier, ids in rows.items():
        for i, fid in enumerate(ids):
            slots[fid] = (end_x - i * 24, row_y[tier], tier)

    for fid, (sx, sy) in scatter.items():
        if fid not in slots:
            continue
        tx, ty, _ = slots[fid]
        mid = (sx + tx) / 2 + 30
        b.append(
            f'<path d="M{sx + 6},{sy} C{mid},{sy} {mid},{ty} {tx - 10},{ty}" fill="none" '
            f'stroke="{c["hair"]}" stroke-width="1.25"/>'
        )
    for fid, (sx, sy) in scatter.items():
        faded = fid not in slots
        b.append(
            f'<circle cx="{sx}" cy="{sy}" r="4.5" fill="{c["muted"]}" '
            f'opacity="{0.3 if faded else 0.95}"/>'
        )
    for fid, (tx, ty, tier) in slots.items():
        color = tier_color(c, tier)
        if color:
            b.append(f'<circle cx="{tx}" cy="{ty}" r="7.5" fill="{color}"/>')
        else:
            b.append(
                f'<circle cx="{tx}" cy="{ty}" r="6.75" fill="none" stroke="{c["ink2"]}" '
                f'stroke-width="1.5" stroke-dasharray="2.6 2.4"/>'
            )
    for tier, y in row_y.items():
        b.append(t(1112, y + 5, tier, size=15, fill=c["ink2"]))
    b.append(
        t(
            738,
            380,
            "The sample engagement: 10 candidates, 8 approved and ranked, 2 held back.",
            size=13,
            fill=c["muted"],
        )
    )
    return svg(W, H, b, "Ten candidate findings sorted into risk tiers; two were not approved")


# --------------------------------------------------------------------------
# Pipeline
# --------------------------------------------------------------------------


def pipeline(c):
    W, H = 1280, 210
    stages = [
        ("Recon summary", "Agent 1", "agent", False),
        ("Classification", "Agent 2", "agent", False),
        ("Approval", "Human gate", "gate", False),
        ("Prioritization", "Agent 3", "agent", True),
        ("Reporting", "Agent 4", "agent", True),
        ("Sign-off", "Human gate", "gate", True),
    ]
    w, h, gap, x0, y = 172, 76, 36, 36, 92
    accent = c["tier"][1]
    b = []
    xs = [x0 + i * (w + gap) for i in range(len(stages))]
    left, right = xs[3], xs[5] + w
    b.append(
        f'<path d="M{left},{y - 18} V{y - 28} H{right} V{y - 18}" fill="none" '
        f'stroke="{accent}" stroke-width="1.5"/>'
    )
    b.append(
        t(
            (left + right) / 2,
            y - 40,
            "This repository",
            size=14,
            fill=c["ink"],
            weight=600,
            anchor="middle",
        )
    )
    for i, (title, caption, kind, ours) in enumerate(stages):
        x = xs[i]
        if kind == "agent":
            stroke = accent if ours else c["hair"]
            b.append(
                f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{c["panel"]}" '
                f'stroke="{stroke}" stroke-width="{1.5 if ours else 1.25}"/>'
            )
        else:
            stroke = accent if ours else c["ink2"]
            b.append(
                f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{h / 2}" fill="none" '
                f'stroke="{stroke}" stroke-width="1.5" stroke-dasharray="5 4"/>'
            )
        b.append(t(x + w / 2, y + 34, title, size=17, weight=600, fill=c["ink"], anchor="middle"))
        b.append(t(x + w / 2, y + 56, caption, size=13, fill=c["ink2"], anchor="middle"))
        if i < len(stages) - 1:
            ax, bx, cy = x + w + 7, x + w + gap - 7, y + h / 2
            b.append(
                f'<line x1="{ax}" y1="{cy}" x2="{bx - 1}" y2="{cy}" stroke="{c["muted"]}" stroke-width="1.5"/>'
            )
            b.append(
                f'<path d="M{bx - 6},{cy - 4.5} L{bx},{cy} L{bx - 6},{cy + 4.5}" fill="none" '
                f'stroke="{c["muted"]}" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>'
            )
    b.append(
        t(
            36,
            200,
            "Tools run only in the hardened sandbox. Every agent works in its own workspace, "
            "cleared after each run.",
            size=13,
            fill=c["ink2"],
        )
    )
    return svg(
        W,
        H,
        b,
        "Pipeline: recon, classification, human approval, prioritization, reporting, human sign-off",
    )


# --------------------------------------------------------------------------
# Ranking chart (from the committed prioritized findings)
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
    W = 1280
    top, row_h, ox, unit = 150, 50, 744, 46
    n_graded = sum(1 for f in items if f["tier"] != "Needs more info")
    sep = 22
    H = top + len(items) * row_h + sep + 70
    b = []
    b.append(t(40, 44, "Synthetic engagement 01", size=19, weight=600, fill=c["ink"]))
    b.append(
        t(
            40,
            70,
            "Eight approved findings, ranked by the rubric. One rejected and one pending "
            "candidate are excluded.",
            size=14,
            fill=c["ink2"],
        )
    )
    # Legend
    lx, ly = 40, 108
    for i, tier in enumerate(TIERS[:4]):
        b.append(
            f'<rect x="{lx}" y="{ly - 10}" width="12" height="12" rx="3" fill="{c["tier"][i]}"/>'
        )
        b.append(t(lx + 20, ly, tier, size=13, fill=c["ink2"]))
        lx += 20 + len(tier) * 6.9 + 24
    b.append(
        f'<rect x="{lx}" y="{ly - 10}" width="22" height="12" rx="3" fill="none" stroke="{c["ink2"]}" '
        f'stroke-width="1.25" stroke-dasharray="3 2.5"/>'
    )
    b.append(t(lx + 30, ly, "Needs more info (if confirmed)", size=13, fill=c["ink2"]))
    lx += 30 + 30 * 6.6 + 24
    b.append(
        f'<line x1="{lx + 4}" y1="{ly - 12}" x2="{lx + 4}" y2="{ly + 3}" stroke="{c["ink"]}" stroke-width="2"/>'
    )
    b.append(t(lx + 14, ly, "CVSS base score", size=13, fill=c["ink2"]))

    rows_y = []
    for i in range(len(items)):
        rows_y.append(top + i * row_h + (sep if i >= n_graded else 0) + row_h / 2)
    grid_top, grid_bottom = top - 6, rows_y[-1] + row_h / 2 + 4
    for v in range(0, 11, 2):
        x = ox + v * unit
        b.append(
            f'<line x1="{x}" y1="{grid_top}" x2="{x}" y2="{grid_bottom}" stroke="{c["grid"]}" stroke-width="1"/>'
        )
        b.append(t(x, grid_bottom + 22, str(v), size=12, fill=c["muted"], anchor="middle"))
    b.append(
        t(
            ox + 5 * unit,
            grid_bottom + 46,
            "Priority score: CVSS base score plus the context adjustment",
            size=13,
            fill=c["ink2"],
            anchor="middle",
        )
    )
    sep_y = top + n_graded * row_h + sep / 2
    b.append(
        f'<line x1="40" y1="{sep_y}" x2="{W - 40}" y2="{sep_y}" stroke="{c["hair"]}" stroke-width="1"/>'
    )

    for f, cy in zip(items, rows_y, strict=True):
        b.append(t(40, cy + 5, str(f["rank"]), size=14, fill=c["muted"]))
        b.append(t(70, cy + 5, f["finding_id"], size=13, fill=c["ink2"], family=MONO))
        b.append(t(140, cy + 5, SHORT[f["finding_id"]], size=15, fill=c["ink"]))
        color = tier_color(c, f["tier"])
        if color:
            b.append(f'<circle cx="{566}" cy="{cy}" r="5" fill="{color}"/>')
        else:
            b.append(
                f'<circle cx="566" cy="{cy}" r="4.5" fill="none" stroke="{c["ink2"]}" '
                f'stroke-width="1.25" stroke-dasharray="2 2"/>'
            )
        b.append(t(580, cy + 5, f["tier"], size=14, fill=c["ink2"]))

        score, base = f["priority_score"], f["base_score"]
        bh = 14
        if f["tier"] == "Needs more info":
            if score is None:
                b.append(t(ox, cy + 5, "Not scored yet", size=13, fill=c["muted"]))
                continue
            wbar = score * unit
            b.append(
                f'<rect x="{ox}" y="{cy - bh / 2}" width="{wbar}" height="{bh}" rx="4" fill="none" '
                f'stroke="{c["ink2"]}" stroke-width="1.25" stroke-dasharray="4 3"/>'
            )
            label = f"{score:.1f} if confirmed"
        else:
            wbar = max(score * unit, 0)
            if wbar > 0:
                r = 4
                b.append(
                    f'<path d="M{ox},{cy - bh / 2} H{ox + wbar - r} Q{ox + wbar},{cy - bh / 2} '
                    f"{ox + wbar},{cy - bh / 2 + r} V{cy + bh / 2 - r} Q{ox + wbar},{cy + bh / 2} "
                    f'{ox + wbar - r},{cy + bh / 2} H{ox} Z" fill="{color}"/>'
                )
            label = f"{score:.1f}"
        if base is not None:
            bx = ox + base * unit
            b.append(
                f'<line x1="{bx}" y1="{cy - 11}" x2="{bx}" y2="{cy + 11}" stroke="{c["ink"]}" '
                f'stroke-width="2" stroke-linecap="round"/>'
            )
        b.append(
            t(
                ox + wbar + 12,
                cy + 5,
                label,
                size=13,
                fill=c["ink"] if color else c["ink2"],
                weight=600 if color else 400,
            )
        )
    return svg(W, H, b, "Ranking of the eight approved findings by priority score")


# --------------------------------------------------------------------------
# Sandbox
# --------------------------------------------------------------------------


def sandbox(c):
    W, H = 1280, 470
    accent = c["tier"][1]
    b = []

    def box(x, y, w, h, layer, title, sub, *, dashed=False, fill="none"):
        dash = ' stroke-dasharray="6 5"' if dashed else ""
        b.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="{fill}" '
            f'stroke="{c["hair"]}" stroke-width="1.25"{dash}/>'
        )
        b.append(t(x + 22, y + 28, layer, size=12, fill=c["muted"]))
        b.append(t(x + 22, y + 50, title, size=16, weight=600, fill=c["ink"]))
        b.append(t(x + 22, y + 71, sub, size=13, fill=c["ink2"]))

    edge = 796  # outer network boundary: blocked paths are cut here
    box(
        36,
        36,
        edge - 36,
        400,
        "Layer 1",
        "Internal network",
        "No gateway, so there is no route out.",
    )
    box(
        66,
        126,
        470,
        290,
        "Layer 2",
        "netguard firewall",
        "Default deny. Allowlisted targets only.",
        dashed=True,
    )
    box(
        96,
        214,
        410,
        182,
        "Layer 3",
        "Executor",
        "No capabilities. Read-only root. Never root.",
        fill=c["panel"],
    )
    b.append(
        f'<rect x="118" y="300" width="196" height="78" rx="10" fill="none" stroke="{c["hair"]}" '
        f'stroke-width="1.25"/>'
    )
    b.append(t(136, 330, "/workspace", size=15, weight=600, fill=c["ink"], family=MONO))
    b.append(t(136, 354, "Only writable mount", size=13, fill=c["ink2"]))

    # Allowed: the single lab target on the lab network.
    b.append(
        f'<rect x="586" y="330" width="180" height="76" rx="12" fill="{c["panel"]}" '
        f'stroke="{c["hair"]}" stroke-width="1.25"/>'
    )
    b.append(t(604, 362, "Lab target", size=15, weight=600, fill=c["ink"]))
    b.append(t(604, 384, "10.66.0.20", size=13, fill=c["ink2"], family=MONO))
    b.append(f'<line x1="506" y1="368" x2="578" y2="368" stroke="{c["ink"]}" stroke-width="1.5"/>')
    b.append(
        f'<path d="M572,363 L578,368 L572,373" fill="none" stroke="{c["ink"]}" stroke-width="1.5" '
        f'stroke-linecap="round" stroke-linejoin="round"/>'
    )
    b.append(t(546, 358, "allowed", size=12, fill=c["ink2"], anchor="middle"))

    # Blocked: each path is cut at the network boundary.
    dests = [
        ("Internet", "1.1.1.1  8.8.8.8"),
        ("Cloud metadata", "169.254.169.254"),
        ("Docker host", "10.66.0.1  172.17.0.1"),
        ("Private ranges", "10/8  172.16/12  192.168/16"),
        ("DNS", "127.0.0.11  8.8.8.8:53"),
    ]
    for i, (name, detail) in enumerate(dests):
        y = 236 + i * 14
        ty = 76 + i * 58
        b.append(
            f'<path d="M506,{y} C650,{y} 680,{ty} {edge - 12},{ty}" fill="none" '
            f'stroke="{c["hair"]}" stroke-width="1.25"/>'
        )
        b.append(
            f'<path d="M{edge - 6},{ty - 6} l12,12 m0,-12 l-12,12" stroke="{accent}" '
            f'stroke-width="2" stroke-linecap="round"/>'
        )
        b.append(
            f'<line x1="{edge + 14}" y1="{ty}" x2="{edge + 40}" y2="{ty}" stroke="{c["hair"]}" '
            f'stroke-width="1.25" stroke-dasharray="2 4"/>'
        )
        b.append(t(edge + 54, ty - 2, name, size=15, weight=600, fill=c["ink"]))
        b.append(t(edge + 54, ty + 19, detail, size=13, fill=c["ink2"], family=MONO))
        b.append(t(1244, ty - 2, "blocked", size=13, fill=c["ink2"], anchor="end"))
    b.append(
        t(edge + 54, 392, "24 of 24 checks pass inside the executor.", size=13, fill=c["ink2"])
    )
    b.append(
        t(edge + 54, 414, "Layer 2 alone also verified with layer 1 off.", size=13, fill=c["ink2"])
    )
    return svg(
        W,
        H,
        b,
        "Three sandbox layers; internet, metadata, host, private ranges and DNS are blocked",
    )


# --------------------------------------------------------------------------
# Kill switch
# --------------------------------------------------------------------------


def killswitch(c):
    W, H = 1280, 230
    accent = c["tier"][1]
    b = []
    b.append(t(40, 92, "989 ms", size=58, weight=600, fill=c["ink"], ls=-1.6))
    b.append(t(42, 126, "From riskreport kill to a clean host.", size=14, fill=c["ink2"]))
    b.append(t(42, 148, "3 containers and 1 network removed.", size=14, fill=c["ink2"]))
    steps = [
        ("Stop flag", "Every agent step", "checks it first"),
        ("Containers", "docker rm --force", "on every session label"),
        ("Networks", "Session networks", "removed"),
        ("Orchestrator", "SIGTERM to recorded", "pids, never pid 0"),
        ("Workspaces", "Every run folder", "deleted"),
        ("Audit", "session_killed event", "with timing"),
    ]
    x0, x1, ly = 380, 1236, 64
    step = (x1 - x0) / (len(steps) - 1)
    b.append(
        f'<line x1="{x0}" y1="{ly}" x2="{x1}" y2="{ly}" stroke="{c["hair"]}" stroke-width="1.5"/>'
    )
    for i, (name, l1, l2) in enumerate(steps):
        x = x0 + i * step
        b.append(
            f'<circle cx="{x}" cy="{ly}" r="13" fill="{c["panel"]}" stroke="{accent if i == 0 else c["hair"]}" stroke-width="1.5"/>'
        )
        b.append(t(x, ly + 5, str(i + 1), size=13, weight=600, fill=c["ink"], anchor="middle"))
        anchor = "start" if i == 0 else "end" if i == len(steps) - 1 else "middle"
        dx = -13 if i == 0 else 13 if i == len(steps) - 1 else 0
        b.append(t(x + dx, ly + 46, name, size=15, weight=600, fill=c["ink"], anchor=anchor))
        b.append(t(x + dx, ly + 68, l1, size=13, fill=c["ink2"], anchor=anchor))
        b.append(t(x + dx, ly + 86, l2, size=13, fill=c["ink2"], anchor=anchor))
    b.append(
        t(
            380,
            208,
            "New sessions stay blocked until a named operator runs riskreport kill --reset.",
            size=13,
            fill=c["ink2"],
        )
    )
    return svg(W, H, b, "Kill switch: six steps, 989 milliseconds")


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
