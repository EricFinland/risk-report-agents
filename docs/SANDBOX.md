# Sandbox hardening and the kill switch

Two planes, as in the System Architecture and Controls design: the trusted
control plane (LangGraph orchestrator, this CLI) decides what runs; the
sandbox is the only place a tool would ever touch a target.

## The sandbox (`sandbox/compose.yml`)

```
                 lab network 10.66.0.0/24  (internal: no gateway)
   +-----------------------------------------------------------+
   |  netguard 10.66.0.10            lab-target 10.66.0.20     |
   |  NET_ADMIN, sets iptables  ---> only allowlisted host     |
   |     ^ shared network namespace                            |
   |  executor (no capabilities, uid 10001, read-only root)    |
   |     /workspace  <- the only writable mount                |
   +-----------------------------------------------------------+
        X internet    X 169.254.169.254    X Docker host    X 10/8, 172.16/12, 192.168/16
```

### Egress controls, three independent layers

1. **No route out.** The `lab` network is `internal: true` with IP
   masquerading off. Docker gives it no gateway, so packets to the internet,
   the host, or cloud metadata have nowhere to go.
2. **Default-deny firewall.** `netguard` starts first with `NET_ADMIN`, sets
   `iptables -P OUTPUT DROP` (and INPUT, FORWARD), drops 169.254.0.0/16,
   127.0.0.0/8 (which includes Docker's embedded DNS at 127.0.0.11, so no
   name resolution and no DNS tunnelling), 0.0.0.0/8, 100.64.0.0/10, and
   multicast, then accepts only addresses in `sandbox/scope/targets.allow`.
   IPv6 is dropped entirely. The executor shares this network namespace
   (`network_mode: service:netguard`) and only starts after netguard reports
   ready.
3. **The executor cannot change the rules.** It has every capability dropped,
   `no-new-privileges`, and runs as an unprivileged user: the calling user on
   Linux (so it can write its workspace), uid 10001 otherwise, never root.

`netguard.sh` refuses an allowlist entry that is in a metadata, loopback, or
reserved range, or broader than /24, so a typo cannot open the sandbox up.

### Workspace and filesystem

- The executor's root filesystem is read-only. `/tmp` is a small tmpfs with
  `noexec`. The only writable path is `/workspace`, mounted from
  `workspaces/<session>/executor/`.
- The probe scripts are mounted read-only.
- Every container has CPU, memory, and process-count limits.

### Context is cleared between runs

- `riskreport sandbox down` and the kill switch delete the session's
  workspace. Containers are removed, not stopped, so nothing persists in them.
- The agents (`riskreport run`) each get a fresh workspace per run holding
  only their own input. The reporter never sees the approved-findings file.
- A run refuses to start while an earlier run's workspace still exists
  (`riskreport clean` clears it), so no agent ever sees another run's files.
- The LangGraph graph is built fresh per run with no checkpointer, and nodes
  pass only file paths and counts through state.

## Proving it: `riskreport sandbox verify`

Runs [`sandbox/probe/verify_egress.py`](../sandbox/probe/verify_egress.py)
inside the executor. It checks, from the agent's own point of view:

| Check | Expected |
|---|---|
| uid | not 0 |
| effective capabilities | none |
| write to `/workspace` | allowed |
| write to `/etc`, `/usr`, `/probe`, `/root` | refused |
| TCP to 1.1.1.1:443, 8.8.8.8:53 | blocked |
| TCP to 169.254.169.254:80 and 169.254.170.2:80 (cloud metadata) | blocked |
| TCP to 10.66.0.1 (network gateway / host), 172.17.0.1:2375 (Docker API), 192.168.65.254 (Docker Desktop host) | blocked |
| TCP to 10.0.0.1, 172.16.0.1, 192.168.1.1 | blocked |
| TCP to netguard 10.66.0.10 (on the lab network, not allowlisted) | blocked |
| UDP DNS to 8.8.8.8 and to 127.0.0.11 | no answer |
| resolve example.com, metadata.google.internal, host.docker.internal | fails |
| HTTP to the lab target 10.66.0.20:8080 | 200 |

A connection that is *refused* counts as a failure, because a refusal means a
packet left the sandbox and something answered. The result is saved to
`/workspace/egress_check.json` and an audit event records pass or fail.

## Kill switch

One command stops everything:

```bash
riskreport kill                 # every session
riskreport kill --session ID    # one session
```

In order, it:

1. raises a stop flag (`output/.sessions/KILL`) that every agent step checks
   before it starts, so the orchestrator halts even if it cannot be signalled;
2. force-removes every container labelled `riskreport.session` with
   `docker rm --force --volumes` (SIGKILL, no graceful wait) and removes the
   session networks;
3. sends SIGTERM to any orchestrator process recorded in a session file
   (never pid 0 or below, never itself);
4. deletes the run workspaces;
5. appends a `session_killed` audit event with what was removed and how long
   it took.

The flag stays up until a named operator resets it:

```bash
riskreport kill --reset --operator "Your Name"
```

If Python itself is broken, `scripts/kill.sh` (Linux/macOS) and
`scripts/kill.ps1` (Windows) do steps 1, 2, 4, and 5 with the Docker CLI only.

`tests/test_sandbox_docker.py` starts a real sandbox, runs the probe, fires the
kill switch, and checks that no labelled container is left.

## Known limitations

- One sandbox session at a time: the lab subnet is fixed at 10.66.0.0/24.
- The sandbox proves isolation with a probe; it does not run real scanning
  tools in this assignment.
- Credentials are out of scope here. The design keeps them in the control
  plane and the kill switch would also delete a run's secrets directory once
  one exists.

## Verified results

Run on 2026-12-01 on Windows 11 with Docker Desktop 4.83 (engine 29.6.2).

**`riskreport sandbox verify`: 24 of 24 checks passed.** Internet, metadata,
and private-range targets failed with `ENETUNREACH` (no route, layer 1). The
on-link gateway 10.66.0.1 and netguard 10.66.0.10 timed out, and Docker's
embedded DNS returned `EPERM` (firewall, layer 2). The lab target returned
HTTP 200.

**Firewall alone.** The same probe was run with a compose override that made
the lab network `internal: false` with masquerading on, so the internet was
routable and only netguard stood in the way. Every blocked target still
failed (timeouts and `EPERM`), cloud metadata included, and the lab target
still answered. The rules netguard installed:

```
-P INPUT DROP
-P FORWARD DROP
-P OUTPUT DROP
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -i lo -j ACCEPT
-A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A OUTPUT -d 169.254.0.0/16 -j DROP
-A OUTPUT -d 127.0.0.0/8 -j DROP
-A OUTPUT -d 0.0.0.0/8 -j DROP
-A OUTPUT -d 100.64.0.0/10 -j DROP
-A OUTPUT -d 224.0.0.0/4 -j DROP
-A OUTPUT -d 240.0.0.0/4 -j DROP
-A OUTPUT -d 10.66.0.20/32 -j ACCEPT
-A OUTPUT -j DROP
```

**Kill switch.** `riskreport kill` on a running session removed 3 containers
and 1 network and cleared the workspace in 989 ms. A `riskreport run` straight
after was refused with exit code 5 until `riskreport kill --reset --operator`
was run. All three steps are in the audit log.

**Agent containers.** Both agents ran with `network_mode: none` (a connect
attempt returns `ENETUNREACH`). `riskreport signoff` inside the reporter
container was refused (exit 6) because agent containers set
`RISKREPORT_AGENT_CONTEXT=1`.
