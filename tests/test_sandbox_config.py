"""Static checks on the sandbox definition (no Docker needed).

The live behavior is proven by tests/test_sandbox_docker.py and by
`riskreport sandbox verify`; these checks catch a weakened config in review.
"""

import ipaddress
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = (ROOT / "sandbox" / "compose.yml").read_text(encoding="utf-8")
NETGUARD = (ROOT / "sandbox" / "netguard" / "netguard.sh").read_text(encoding="utf-8")
ALLOW = (ROOT / "sandbox" / "scope" / "targets.allow").read_text(encoding="utf-8")

NEVER = [ipaddress.ip_network(n) for n in ("169.254.0.0/16", "127.0.0.0/8", "0.0.0.0/8")]


def _service(name: str) -> str:
    match = re.search(rf"\n  {name}:\n(.*?)(?=\n  [a-z-]+:\n|\Z)", COMPOSE, re.S)
    assert match, name
    return match.group(1)


def test_lab_network_has_no_gateway():
    assert re.search(r"lab:\n\s+internal: true", COMPOSE)
    assert '"com.docker.network.bridge.enable_ip_masquerade": "false"' in COMPOSE.replace(
        'com.docker.network.bridge.enable_ip_masquerade: "false"',
        '"com.docker.network.bridge.enable_ip_masquerade": "false"',
    )


def test_every_service_is_hardened_and_labelled():
    anchor = COMPOSE.split("x-hardened: &hardened", 1)[1].split("\nnetworks:", 1)[0]
    for line in ("read_only: true", "cap_drop: [ALL]", "no-new-privileges:true", "pids_limit"):
        assert line in anchor
    assert "riskreport.session: ${SESSION_ID" in anchor
    for service in ("netguard", "executor", "lab-target"):
        assert "<<: *hardened" in _service(service), service


def test_only_netguard_gets_a_capability():
    assert COMPOSE.count("cap_add") == 1
    assert "cap_add: [NET_ADMIN]" in _service("netguard")


def test_executor_is_confined():
    executor = _service("executor")
    assert 'network_mode: "service:netguard"' in executor
    assert "condition: service_healthy" in executor
    assert 'user: "${SANDBOX_UID:-10001}:${SANDBOX_GID:-10001}"' in executor
    assert "noexec" in executor
    assert 'RISKREPORT_AGENT_CONTEXT: "1"' in executor
    mounts = [ln.strip()[2:] for ln in executor.splitlines() if ln.strip().startswith("- ")]
    mounts = [m for m in mounts if ":/" in m]
    writable = [m for m in mounts if not m.endswith(":ro")]
    assert len(writable) == 1 and writable[0].endswith(":/workspace"), writable


def test_firewall_is_default_deny_with_metadata_dropped_before_allows():
    assert "iptables -P OUTPUT DROP" in NETGUARD
    assert "iptables -P INPUT DROP" in NETGUARD
    assert NETGUARD.index('iptables -A OUTPUT -d "$net" -j DROP') < NETGUARD.index(
        'iptables -A OUTPUT -d "$target" -j ACCEPT'
    )
    assert "169.254.0.0/16" in NETGUARD and "127.0.0.0/8" in NETGUARD
    assert "ip6tables -P" in NETGUARD
    assert NETGUARD.rstrip().endswith("exec sleep infinity")


def test_allowlist_is_narrow_and_safe():
    entries = [line.split("#")[0].strip() for line in ALLOW.splitlines()]
    entries = [e for e in entries if e]
    assert entries, "allowlist must not be empty"
    for entry in entries:
        net = ipaddress.ip_network(entry, strict=False)
        assert net.prefixlen >= 24, entry
        assert not any(net.overlaps(bad) for bad in NEVER), entry
        assert net.subnet_of(ipaddress.ip_network("10.66.0.0/24")), entry
