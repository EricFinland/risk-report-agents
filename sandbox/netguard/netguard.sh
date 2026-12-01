#!/bin/sh
# Default-deny egress for the sandbox network namespace.
# Runs once at start with NET_ADMIN, writes /run/netguard.ready, then idles to
# hold the namespace. The executor shares this namespace with no capabilities,
# so it cannot change these rules.
set -eu

ALLOW_FILE=/etc/netguard/targets.allow
READY=/run/netguard.ready
rm -f "$READY"

die() { echo "netguard: $*" >&2; exit 1; }

# Ranges that are never reachable, even if someone lists them as targets.
NEVER="169.254.0.0/16 127.0.0.0/8 0.0.0.0/8 100.64.0.0/10 224.0.0.0/4 240.0.0.0/4"

allowed=""
while IFS= read -r line || [ -n "$line" ]; do
  entry=$(echo "$line" | sed 's/#.*//' | tr -d '[:space:]')
  [ -z "$entry" ] && continue
  echo "$entry" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}(/([0-9]|[12][0-9]|3[0-2]))?$' \
    || die "invalid allowlist entry: $entry"
  case "$entry" in
    169.254.*|127.*|0.*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*|22[4-9].*|2[3-5][0-9].*)
      die "refusing reserved or metadata address in allowlist: $entry" ;;
  esac
  case "$entry" in
    */*) prefix=${entry#*/}; [ "$prefix" -ge 24 ] || die "allowlist entry broader than /24: $entry" ;;
  esac
  allowed="$allowed $entry"
done < "$ALLOW_FILE"
[ -n "$allowed" ] || die "allowlist is empty"

# IPv4
iptables -F
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT DROP
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -i lo -j ACCEPT
iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
for net in $NEVER; do
  iptables -A OUTPUT -d "$net" -j DROP
done
# Docker's embedded DNS lives on 127.0.0.11 (caught by 127.0.0.0/8 above): no name
# resolution, so no DNS tunnelling. Targets are addressed by IP.
for target in $allowed; do
  iptables -A OUTPUT -d "$target" -j ACCEPT
done
iptables -A OUTPUT -j DROP

# IPv6: nothing in or out. Ignore errors when the kernel has IPv6 disabled.
for chain in INPUT FORWARD OUTPUT; do ip6tables -P "$chain" DROP 2>/dev/null || true; done
ip6tables -F 2>/dev/null || true

iptables -S > /run/netguard.rules
echo "netguard: default deny, allowed:$allowed"
touch "$READY"
exec sleep infinity
