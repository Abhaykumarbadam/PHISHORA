#!/usr/bin/env sh
set -eu

PROXY_IP="${PROXY_IP:-172.30.10.10}"
PROXY_PORT="${PROXY_PORT:-3128}"

# Default-deny IPv4 and IPv6 policies inside browser network namespace
iptables -F
iptables -X
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT DROP

ip6tables -F
ip6tables -X
ip6tables -P INPUT DROP
ip6tables -P FORWARD DROP
ip6tables -P OUTPUT DROP

# Allow established/related return traffic only
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Allow ONLY outbound TCP to the ValidatingEgressProxy endpoint
# Note: loopback TCP (127.0.0.1), all UDP (DNS 53, QUIC 443), RFC1918 direct,
# link-local/cloud metadata (169.254.169.254), and host bridge IPs remain DROPPED.
iptables -A OUTPUT -p tcp -d "${PROXY_IP}" --dport "${PROXY_PORT}" -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT

echo "=== IPv4 iptables rules ==="
iptables -S
echo "=== IPv6 ip6tables rules ==="
ip6tables -S

# Idle forever holding the locked netns while unprivileged browser attaches via --network=container:...
exec sleep infinity
