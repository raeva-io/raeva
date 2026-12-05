#!/bin/sh
# Run a command where host names resolve but no connection leaves the
# machine, as under a macOS sandbox that denies outbound network access:
#
#   test-fixtures/no-network/run.sh [drop|refuse|unreachable] <command> [args...]
#
# The command runs as root of a new user and network namespace, so no
# privileges are needed. Loopback works. Every other address is routed to
# a dummy interface, where nftables `drop`s the packets (the default: a
# connect times out, as a firewall that drops makes it, and a request is
# retried) or answers with a TCP reset (`refuse`: the connect is refused);
# `unreachable` leaves only loopback, so a connect has no route. Names
# resolve through the host's resolver when nsswitch reaches it over a
# socket (systemd-resolved does); else list hosts in NO_NETWORK_HOSTS and
# they are looked up before the namespace starts and written to its
# /etc/hosts. Last it prints to stderr how many connections the command
# tried to open past loopback (TCP SYNs and UDP packets, retries
# included), so a run that made none can say so, and how many DNS packets
# it sent to a name server past loopback, which go unanswered. Needs
# unshare, ip and nft.
set -eu
inside=
[ "${1:-}" != --no-network-inside ] || { inside=1; shift; }
mode=drop
case "${1:-}" in drop | refuse | unreachable) mode=$1; shift ;; esac
[ $# -gt 0 ] || { echo "usage: $0 [drop|refuse|unreachable] <command> [args...]" >&2; exit 2; }
if [ -z "$inside" ]; then
    hosts=
    if [ -n "${NO_NETWORK_HOSTS:-}" ]; then
        hosts=$(mktemp)
        trap 'rm -f "$hosts"' EXIT
        { cat /etc/hosts; for host in $NO_NETWORK_HOSTS; do
            getent ahosts "$host" | awk -v h="$host" '$2 == "STREAM" { print $1, h }'
        done; } > "$hosts"
    fi
    NO_NETWORK_OUTSIDE=$(readlink /proc/self/ns/net) NO_NETWORK_HOSTS_FILE=$hosts \
        unshare --user --map-root-user --net --mount -- "$0" --no-network-inside "$mode" "$@"
    exit $?
fi
# Only the namespace the branch above made is set up, never the caller's.
[ -n "${NO_NETWORK_OUTSIDE:-}" ] && [ "$(readlink /proc/self/ns/net)" != "$NO_NETWORK_OUTSIDE" ] || {
    echo "$0: not in a new network namespace" >&2; exit 2; }
[ -z "${NO_NETWORK_HOSTS_FILE:-}" ] || mount --bind "$NO_NETWORK_HOSTS_FILE" /etc/hosts
ip link set lo up
if [ "$mode" != unreachable ]; then
    ip link add nonet0 type dummy
    ip link set nonet0 up
    ip addr add 10.255.0.2/24 dev nonet0
    ip route add default via 10.255.0.1 dev nonet0
    ip -6 addr add fd00:255::2/64 dev nonet0 nodad
    ip -6 route add default via fd00:255::1 dev nonet0
    verdict=drop
    [ "$mode" = drop ] || verdict="reject with tcp reset"
    nft -f - <<NFT
table inet no_network {
    counter attempts { }
    counter lookups { }
    chain out {
        type filter hook output priority 0; policy accept;
        oifname "lo" accept
        tcp flags & (syn | ack) == syn counter name attempts
        udp dport 53 counter name lookups accept
        meta l4proto udp counter name attempts
        meta l4proto tcp $verdict
        drop
    }
}
NFT
fi
unset NO_NETWORK_OUTSIDE NO_NETWORK_HOSTS_FILE
status=0
"$@" || status=$?
if [ "$mode" = unreachable ]; then
    echo "no-network: no route past loopback, so no packet left to count" >&2
else
    count() { nft list counter inet no_network "$1" | awk '$1 == "packets" { print $2 }'; }
    echo "no-network: $(count attempts) connection attempts past loopback, $(count lookups) DNS packets" >&2
fi
exit "$status"
