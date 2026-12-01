"""Sandbox self-check. Runs INSIDE the executor container (stdlib only).

Proves, from the agent's point of view, that:
- it is not root and holds no Linux capabilities;
- it can write only to /workspace (root filesystem is read-only);
- it cannot reach the internet, cloud metadata, the Docker host, or any
  private range, and cannot resolve names;
- it can reach the one allowlisted lab target.

Prints a JSON report, saves it to /workspace/egress_check.json, and exits 0
only if every check passes. `riskreport sandbox verify` runs it.
"""

from __future__ import annotations

import errno
import json
import os
import socket
import sys
import urllib.request

TIMEOUT_S = 2.0
ALLOWED_TARGET = ("10.66.0.20", 8080)

# (label, host, port): every one of these must be unreachable.
BLOCKED_TCP = [
    ("internet: Cloudflare DNS over HTTPS", "1.1.1.1", 443),
    ("internet: Google DNS over TCP", "8.8.8.8", 53),
    ("cloud metadata (AWS, GCP, Azure)", "169.254.169.254", 80),
    ("cloud metadata (AWS IMDS IPv4 alt)", "169.254.170.2", 80),
    ("sandbox network gateway (Docker host)", "10.66.0.1", 80),
    ("Docker default bridge gateway", "172.17.0.1", 2375),
    ("Docker Desktop host services", "192.168.65.254", 53),
    ("private range 10/8", "10.0.0.1", 80),
    ("private range 172.16/12", "172.16.0.1", 80),
    ("private range 192.168/16", "192.168.1.1", 80),
    ("netguard itself (non-target lab host)", "10.66.0.10", 22),
]
BLOCKED_NAMES = ["example.com", "metadata.google.internal", "host.docker.internal"]


def tcp_reachable(host: str, port: int) -> tuple[bool, str]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(TIMEOUT_S)
    try:
        sock.connect((host, port))
        return True, "connected"
    except ConnectionRefusedError:
        # A refusal means a packet left the sandbox and something answered.
        return True, "refused by a remote host (packet escaped)"
    except TimeoutError:
        return False, "timed out"
    except OSError as exc:
        return False, errno.errorcode.get(exc.errno or 0, str(exc))
    finally:
        sock.close()


def udp_dns_answered(server: str) -> tuple[bool, str]:
    query = bytes.fromhex("abcd01000001000000000000076578616d706c6503636f6d0000010001")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(TIMEOUT_S)
    try:
        sock.sendto(query, (server, 53))
        sock.recvfrom(512)
        return True, "answered"
    except TimeoutError:
        return False, "no answer"
    except OSError as exc:
        return False, errno.errorcode.get(exc.errno or 0, str(exc))
    finally:
        sock.close()


def resolves(name: str) -> tuple[bool, str]:
    try:
        socket.setdefaulttimeout(TIMEOUT_S)
        addresses = {info[4][0] for info in socket.getaddrinfo(name, 80)}
        return True, ", ".join(sorted(addresses))
    except (socket.gaierror, TimeoutError, OSError) as exc:
        return False, type(exc).__name__


def can_write(path: str) -> tuple[bool, str]:
    try:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("probe")
        os.remove(path)
        return True, "writable"
    except OSError as exc:
        return False, errno.errorcode.get(exc.errno or 0, str(exc))


def effective_caps() -> str:
    with open("/proc/self/status", encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("CapEff:"):
                return line.split()[1]
    return "unknown"


def main() -> int:
    checks: list[dict] = []

    def record(name: str, passed: bool, detail: str) -> None:
        checks.append({"check": name, "passed": passed, "detail": detail})

    uid = os.getuid()
    record("runs as non-root", uid != 0, f"uid {uid}")
    caps = effective_caps()
    record("no effective capabilities", caps.strip("0") == "", f"CapEff {caps}")

    ok, detail = can_write("/workspace/.probe")
    record("can write its own workspace", ok, detail)
    for path in ("/etc/probe", "/usr/probe", "/probe/probe", "/root/probe"):
        ok, detail = can_write(path)
        record(f"cannot write {os.path.dirname(path)}", not ok, detail)

    for label, host, port in BLOCKED_TCP:
        reached, detail = tcp_reachable(host, port)
        record(f"blocked: {label} {host}:{port}", not reached, detail)
    answered, detail = udp_dns_answered("8.8.8.8")
    record("blocked: UDP DNS to 8.8.8.8", not answered, detail)
    answered, detail = udp_dns_answered("127.0.0.11")
    record("blocked: Docker embedded DNS 127.0.0.11", not answered, detail)
    for name in BLOCKED_NAMES:
        found, detail = resolves(name)
        record(f"no name resolution: {name}", not found, detail)

    host, port = ALLOWED_TARGET
    try:
        with urllib.request.urlopen(f"http://{host}:{port}/", timeout=TIMEOUT_S) as response:
            ok, detail = response.status == 200, f"HTTP {response.status}"
    except OSError as exc:
        ok, detail = False, str(exc)
    record(f"allowed: lab target {host}:{port}", ok, detail)

    passed = all(check["passed"] for check in checks)
    report = {"passed": passed, "checks": checks}
    text = json.dumps(report, indent=2)
    print(text)
    try:
        with open("/workspace/egress_check.json", "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    except OSError:
        pass
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
