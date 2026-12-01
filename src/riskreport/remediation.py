"""Remediation guidance and fix-by targets, keyed by CWE and tier.

Static text written for this project. The reporting agent looks guidance up
here; it never generates it. Unknown CWEs get the generic entry, which tells
the owner to confirm the fix with the security team.
"""

from __future__ import annotations

from dataclasses import dataclass

from riskreport.models import Tier

# Target time to fix, by tier. Leadership reads these as the commitment to track.
FIX_BY: dict[Tier, str] = {
    "Critical": "within 7 days",
    "High": "within 30 days",
    "Medium": "within 90 days",
    "Low": "next scheduled maintenance",
    "Needs more info": "confirm or dismiss within 14 days",
}


@dataclass(frozen=True)
class Guidance:
    action: str
    steps: tuple[str, ...]
    verify: str


_GENERIC = Guidance(
    action="Confirm the issue with the asset owner and apply the vendor's recommended fix.",
    steps=(
        "Reproduce the finding from the evidence references with the asset owner.",
        "Apply the vendor fix or a compensating control agreed with the security team.",
    ),
    verify="Re-run the check that produced the evidence and attach the result to the ticket.",
)

_BY_CWE: dict[str, Guidance] = {
    "CWE-1104": Guidance(
        action="Upgrade to a supported release and restrict who can reach the service.",
        steps=(
            "Plan an upgrade to a vendor-supported major version and test it on a copy first.",
            "Until then, allow connections only from the application servers that need them.",
            "Add the component to the patch inventory so end-of-life dates are tracked.",
        ),
        verify="Confirm the new version string and that other hosts can no longer connect.",
    ),
    "CWE-294": Guidance(
        action="Require SMB signing on the server and on domain clients.",
        steps=(
            "Enable 'Digitally sign communications (always)' for the SMB server through Group "
            "Policy.",
            "Roll out the same setting to clients, starting with a pilot group.",
            "Disable SMBv1 if it is still enabled.",
        ),
        verify="Re-run the SMB security-mode check and confirm signing is required.",
    ),
    "CWE-324": Guidance(
        action="Replace the expired certificate and automate renewal.",
        steps=(
            "Issue a new certificate from the internal CA or a public CA as appropriate.",
            "Set up automatic renewal or an expiry alert at least 30 days ahead.",
        ),
        verify="Check the certificate dates the service presents after the change.",
    ),
    "CWE-668": Guidance(
        action="Remove direct internet access to remote administration services.",
        steps=(
            "Confirm whether the NAT rule is live with an external reachability test.",
            "Put vendor access behind a VPN or remote access gateway with multi-factor "
            "authentication.",
            "Remove the NAT rule once the gateway is in place.",
        ),
        verify="Test from outside the network that the port no longer answers.",
    ),
    "CWE-193": Guidance(
        action="Upgrade the web server to a fixed release.",
        steps=(
            "Upgrade to a release outside the affected range listed in the advisory.",
            "If an upgrade must wait, remove the resolver directive or point it only at "
            "trusted resolvers.",
        ),
        verify="Confirm the version string after the upgrade and re-run the version check.",
    ),
    "CWE-364": Guidance(
        action="Confirm the package patch level and update the SSH server if it is affected.",
        steps=(
            "Ask the owner for the installed package version and its changelog.",
            "If the fix is not present, apply the distribution security update.",
            "As an interim control, set LoginGraceTime to 0 only if the vendor advisory "
            "recommends it.",
        ),
        verify="Record the package version and the advisory that covers it in the ticket.",
    ),
    "CWE-548": Guidance(
        action="Turn off automatic directory listings and remove backup files from the web root.",
        steps=(
            "Disable autoindex (or the equivalent) for the affected path.",
            "Move the backup archives out of any path the web server can serve.",
            "Check the web server logs for earlier downloads of the archives.",
        ),
        verify="Request the path again and confirm it no longer lists files.",
    ),
}


def guidance_for(cwe: str | None) -> Guidance:
    """Return the guidance for `cwe`, or the generic entry."""
    return _BY_CWE.get(cwe or "", _GENERIC)


def has_specific_guidance(cwe: str | None) -> bool:
    return (cwe or "") in _BY_CWE
