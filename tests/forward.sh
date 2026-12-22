#!/usr/bin/env bash
# Executar na raiz do projeto com sudo bash tests/forward.sh routed ou bridge.
set -euo pipefail

if [[ $EUID != 0 || $# != 1 || ( $1 != routed && $1 != bridge ) ]]; then
    echo "Uso: sudo bash tests/forward.sh routed|bridge" >&2
    exit 2
fi

scope=$1
cli="$PWD/.venv/bin/guardiao"
example="examples/$scope.yaml"
plan=$("$cli" plan "$example")
left="g05-a-$$"
edge="g05-fw-$$"
right="g05-b-$$"
created=()
cleanup() {
    for ns in "${created[@]}"; do
        ip netns del "$ns" || echo "Falha ao excluir $ns" >&2
    done
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
for ns in "$left" "$edge" "$right"; do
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

if [[ $scope == bridge ]]; then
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

ping_a() { ip netns exec "$left" ping -n -c 1 -W 2 "$1" >/dev/null; }
tcp() {
    # Uma recusa TCP comprova que a porta fechada do outro cliente foi alcançada.
    ip netns exec "$1" python3 -I - "$2" "$3" "$4" <<'PY'
import errno, socket, sys
dst, port, verdict = sys.argv[1:]
family = socket.AF_INET6 if ":" in dst else socket.AF_INET
with socket.socket(family, socket.SOCK_STREAM) as client:
    client.settimeout(1.5)
    code = client.connect_ex((dst, int(port)))
expected = {errno.ECONNREFUSED} if verdict == "accept" else {errno.EAGAIN, errno.ETIMEDOUT}
if code not in expected:
    sys.exit(f"Esperado {verdict} para TCP {dst} porta {port}, recebido errno {code}")
PY
}

# A cadeia input e uma tabela independente têm de sobreviver às duas trocas.
firewall -f - <<NFT
create table inet guardiao
add chain inet guardiao input { type filter hook input priority 0; policy accept; }
add rule inet guardiao input ip saddr 192.0.2.10 ip daddr 192.0.2.1 icmp type echo-request counter accept comment "acesso-local"
create table inet vizinha
add chain inet vizinha sentinela
create table $family $table
add chain $family $table forward { type filter hook forward priority 0; policy accept; }
add rule $family $table forward counter accept comment "anterior"
NFT
input=$(firewall -sn list table inet guardiao)
neighbor=$(firewall -sn list table inet vizinha)
backup=$(firewall -sn list table "$family" "$table")
replace="delete table $family $table"
candidate="$replace"$'\n'"$plan"
restore="$replace"$'\n'"$backup"
firewall --check -f - <<<"$candidate"
firewall --check -f - <<<"$restore"
ping_a "$b4"
# A primeira descoberta de vizinhos IPv6 pode demorar mais que a sonda TCP.
ip netns exec "$left" ping -6 -n -c 1 -W 6 "$b6" >/dev/null
tcp "$left" "$b4" 8080 accept
tcp "$left" "$b6" 8443 accept

firewall -f - <<<"$candidate"
device "$cli" compare "$example" --live
if ping_a "$b4"; then
    echo "O ping de A para B deveria ter sido descartado." >&2
    exit 1
else
    [[ $? == 1 ]] || { echo "Erro ao executar ping." >&2; exit 1; }
fi
ping_a 192.0.2.1
ping_a "$b6"
tcp "$left" "$b4" 8080 drop
tcp "$left" "$b4" 8081 accept
tcp "$right" 192.0.2.10 8080 accept
tcp "$left" "$b6" 8443 drop

check_counters() {
    python3 -I -c '
import json, sys
pending = set(sys.argv[2:])
for obj in json.load(sys.stdin)["nftables"]:
    rule = obj.get("rule", {})
    expr = rule.get("expr", [])
    if any(sys.argv[1] in part for part in expr) and any(
        part.get("counter", {}).get("packets", 0) > 0 for part in expr
    ):
        pending.discard(rule.get("comment"))
if pending:
    sys.exit("Sem decisão registrada em " + ", ".join(sorted(pending)))
' "$@"
}
firewall -j list chain inet guardiao input | check_counters accept acesso-local
capture=$(firewall -j list chain "$family" "$table" forward)
check_counters drop bloqueia-ping bloqueia-web bloqueia-v6 <<<"$capture"
"$cli" status --scope "$scope" <<<"$capture"
[[ $(firewall -sn list table inet guardiao) == "$input" ]]
[[ $(firewall -sn list table inet vizinha) == "$neighbor" ]]

firewall -f - <<<"$restore"
[[ $(firewall -sn list table "$family" "$table") == "$backup" ]]
[[ $(firewall -sn list table inet guardiao) == "$input" ]]
[[ $(firewall -sn list table inet vizinha) == "$neighbor" ]]
ping_a "$b4"
ping_a 192.0.2.1
tcp "$left" "$b4" 8080 accept
tcp "$left" "$b6" 8443 accept
echo "OK — $scope, ICMP, TCP IPv4/IPv6, acesso local, tabelas preservadas e reversão."
