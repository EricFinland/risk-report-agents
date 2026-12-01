"""CVSS v3.1 base vector parsing and base score calculation.

Used to check that the score the classifier handed over matches its own
vector. A mismatch means the classification cannot be trusted as-is, so the
prioritizer sends the finding to "Needs more info" instead of ranking it.

Formulas and weights: FIRST, CVSS v3.1 Specification, section 7.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

_WEIGHTS: dict[str, dict[str, float]] = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


class CvssError(ValueError):
    """The vector is not a valid CVSS v3.1 base vector."""


@dataclass(frozen=True)
class CvssVector:
    metrics: dict[str, str]

    @property
    def confidentiality(self) -> str:
        return self.metrics["C"]

    @property
    def integrity(self) -> str:
        return self.metrics["I"]

    @property
    def availability(self) -> str:
        return self.metrics["A"]


def parse_vector(vector: str) -> CvssVector:
    """Parse a `CVSS:3.1/AV:N/...` base vector. Raises CvssError if invalid."""
    parts = vector.split("/")
    if not parts or parts[0] != "CVSS:3.1":
        raise CvssError(f"not a CVSS 3.1 vector: {vector!r}")
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        key, sep, value = part.partition(":")
        if not sep or key in metrics:
            raise CvssError(f"malformed or repeated metric {part!r}")
        metrics[key] = value
    missing = [key for key in _REQUIRED if key not in metrics]
    extra = [key for key in metrics if key not in _REQUIRED]
    if missing or extra:
        raise CvssError(f"base metrics wrong: missing {missing}, unexpected {extra}")
    for key in _REQUIRED:
        allowed = {"S": {"U", "C"}, "PR": set(_PR_UNCHANGED)}.get(key) or set(_WEIGHTS[key])
        if metrics[key] not in allowed:
            raise CvssError(f"invalid value {metrics[key]!r} for {key}")
    return CvssVector(metrics=metrics)


def _roundup(value: float) -> float:
    """CVSS v3.1 Roundup (Appendix A): smallest one-decimal number >= value."""
    as_int = round(value * 100000)
    if as_int % 10000 == 0:
        return as_int / 100000.0
    return (math.floor(as_int / 10000) + 1) / 10.0


def base_score(vector: CvssVector) -> float:
    """Return the CVSS v3.1 base score for `vector`."""
    m = vector.metrics
    changed = m["S"] == "C"
    iss = 1 - (
        (1 - _WEIGHTS["C"][m["C"]]) * (1 - _WEIGHTS["I"][m["I"]]) * (1 - _WEIGHTS["A"][m["A"]])
    )
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    pr = (_PR_CHANGED if changed else _PR_UNCHANGED)[m["PR"]]
    exploitability = 8.22 * _WEIGHTS["AV"][m["AV"]] * _WEIGHTS["AC"][m["AC"]] * pr
    exploitability *= _WEIGHTS["UI"][m["UI"]]
    if impact <= 0:
        return 0.0
    if changed:
        return _roundup(min(1.08 * (impact + exploitability), 10))
    return _roundup(min(impact + exploitability, 10))
