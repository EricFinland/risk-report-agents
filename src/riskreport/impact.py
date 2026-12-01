"""Likely business impact of a finding, from asset context and the CVSS vector.

Built from fixed phrases and input fields only, so every statement traces back
to the asset record or the vector. Nothing is inferred beyond those fields.
"""

from __future__ import annotations

from riskreport.cvss import CvssError, parse_vector
from riskreport.models import Asset, BusinessImpact, Finding
from riskreport.sanitizer import clean_text

_LEVEL_ORDER = ("limited", "moderate", "significant", "severe")
_BY_CRITICALITY = {
    "critical": "severe",
    "high": "significant",
    "medium": "moderate",
    "low": "limited",
}
_BY_SENSITIVITY = {
    "regulated": "severe",
    "confidential": "significant",
    "internal": "moderate",
    "public": "limited",
}
_VERBS = {
    "confidentiality": "read data it should not see",
    "integrity": "change data or traffic",
    "availability": "disrupt the service",
}
_SENSITIVITY_SENTENCE = {
    "regulated": "The data is regulated, so a breach could trigger legal notification duties "
    "and regulator scrutiny.",
    "confidential": "The data is confidential to the business, so exposure would hurt trust and "
    "could help further attacks.",
    "internal": "The data is internal only, so direct harm from exposure is limited.",
    "public": "The data is already public, so disclosure itself causes little harm.",
}


def impact_types(finding: Finding) -> list[str]:
    """Impact types the vector rates above None, in C, I, A order."""
    if finding.cvss is None:
        return []
    try:
        vector = parse_vector(finding.cvss.vector)
    except CvssError:
        return []
    found = []
    if vector.confidentiality != "N":
        found.append("confidentiality")
    if vector.integrity != "N":
        found.append("integrity")
    if vector.availability != "N":
        found.append("availability")
    return found


def assess(finding: Finding, asset: Asset) -> BusinessImpact:
    """Return the business impact statement for `finding` on `asset`."""
    level = max(
        _BY_CRITICALITY[asset.criticality],
        _BY_SENSITIVITY[asset.data_sensitivity],
        key=_LEVEL_ORDER.index,
    )
    types = impact_types(finding)
    name = clean_text(asset.hostname or asset.ip)
    role = clean_text(asset.role)
    owner = clean_text(asset.business_owner)
    if types:
        verbs = [_VERBS[kind] for kind in types]
        action = verbs[0] if len(verbs) == 1 else ", ".join(verbs[:-1]) + ", or " + verbs[-1]
        if len(verbs) == 2:
            action = f"{verbs[0]} or {verbs[1]}"
        lead = f"An attacker who uses this weakness could {action} on the {role} ({name})"
    elif finding.cvss is None:
        lead = f"Impact on the {role} ({name}) cannot be stated until the finding is scored"
    else:
        lead = f"This item records the {role} ({name}) and has no direct security impact"
    data = [clean_text(item) for item in asset.data_types]
    listed = (
        data[0] if len(data) == 1 else ", ".join(data[:-1]) + " and " + data[-1] if data else ""
    )
    holds = f", which holds {listed}" if data else ""
    sentence = f"{lead}. {owner} relies on this system{holds}."
    summary = f"{sentence} {_SENSITIVITY_SENTENCE[asset.data_sensitivity]}"
    if asset.exposure == "internet":
        summary += " The system is reachable from the internet."
    return BusinessImpact(level=level, impact_types=types, summary=summary)
