#!/usr/bin/env bash
# Bibliotecas dos laboratórios. O chamador define scope e ativa set -euo pipefail.
if [[ $EUID != 0 || ! ${scope:-} =~ ^(input|bridge|routed)$ ]]; then
    echo "Laboratório sem privilégios ou escopo inválido." >&2
    exit 2
fi
left="gfw-a-$$"
edge="gfw-fw-$$"
right="gfw-b-$$"
created=()
cleanup() {
    for ns in "${created[@]}"; do
        ip netns del "$ns" || echo "Falha ao excluir $ns" >&2
    done
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
nodes=("$left" "$edge")
if [[ $scope == input ]]; then
    right=$edge
else
    nodes+=("$right")
fi
for ns in "${nodes[@]}"; do
    ip netns add "$ns"
    created+=("$ns")
    ip -n "$ns" link set lo up
done

device() { ip netns exec "$edge" "$@"; }
firewall() { device nft "$@"; }
attach_client() {
    local ns=$1 port=$2 mac=$3 ipv4=$4 ipv6=$5
    ip -n "$ns" link add eth0 type veth peer name "$port"
    ip -n "$ns" link set "$port" netns "$edge"
    ip -n "$ns" link set eth0 address "$mac"
    ip -n "$ns" addr add "$ipv4/24" dev eth0
    ip -n "$ns" -6 addr add "$ipv6/64" dev eth0 nodad
    ip -n "$ns" link set eth0 up
    ip -n "$edge" link set "$port" up
}

if [[ $scope == input ]]; then
    family=inet
    table=guardiao
    b4=192.0.2.1
    b6=2001:db8:1::1
elif [[ $scope == bridge ]]; then
    family=bridge
    table=guardiao_bridge
    b4=192.0.2.20
    b6=2001:db8:1::20
    if ! firewall --check create table "$family" "$table"; then
        echo "Verifique o suporte a nftables bridge (CONFIG_NF_TABLES_BRIDGE) no kernel da VM." >&2
        exit 1
    fi
else
    family=inet
    table=guardiao_route
    b4=198.51.100.20
    b6=2001:db8:2::20
fi
attach_client "$left" lan0 02:00:00:00:00:10 192.0.2.10 2001:db8:1::10
if [[ $scope == input ]]; then
    ip -n "$edge" addr add "$b4/24" dev lan0
    ip -n "$edge" -6 addr add "$b6/64" dev lan0 nodad
    return 0
fi
attach_client "$right" lan1 02:00:00:00:00:20 "$b4" "$b6"

if [[ $scope == bridge ]]; then
    ip -n "$edge" link add br0 type bridge
    ip -n "$edge" link set lan0 master br0
    ip -n "$edge" link set lan1 master br0
    ip -n "$edge" addr add 192.0.2.1/24 dev br0
    ip -n "$edge" link set br0 up
else
    # O encaminhamento só é habilitado no namespace descartável do roteador.
    device bash -ec 'echo 1 > /proc/sys/net/ipv4/ip_forward
                     echo 1 > /proc/sys/net/ipv6/conf/all/forwarding'
    ip -n "$edge" addr add 192.0.2.1/24 dev lan0
    ip -n "$edge" addr add 198.51.100.1/24 dev lan1
    ip -n "$edge" -6 addr add 2001:db8:1::1/64 dev lan0 nodad
    ip -n "$edge" -6 addr add 2001:db8:2::1/64 dev lan1 nodad
    ip -n "$left" route add 198.51.100.0/24 via 192.0.2.1
    ip -n "$right" route add 192.0.2.0/24 via 198.51.100.1
    ip -n "$left" -6 route add 2001:db8:2::/64 via 2001:db8:1::1
    ip -n "$right" -6 route add 2001:db8:1::/64 via 2001:db8:2::1
fi
