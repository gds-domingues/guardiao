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
source tests/net-lab.sh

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
