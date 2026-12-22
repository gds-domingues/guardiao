#!/usr/bin/env bash
# Uso na VM: sudo bash tests/lab.sh plano.nft
set -euo pipefail

if [[ $EUID != 0 || $# != 1 || ! -f $1 ]]; then
    echo "Uso: sudo bash tests/lab.sh plano.nft" >&2
    exit 2
fi
plan=$(<"$1")  # Verificar e carregar o mesmo conteúdo.
client="guardiao-cli-$$"
server="guardiao-srv-$$"
created=()

cleanup() {
    if [[ -n ${watchdog:-} ]]; then
        wait "$watchdog" || true
    fi
    for ns in "${created[@]}"; do
        ip netns del "$ns" || echo "Falha ao excluir $ns" >&2
    done
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
for ns in "$client" "$server"; do
    ip netns add "$ns"
    created+=("$ns")
    ip -n "$ns" link set lo up
done

# As duas pontas nascem no cliente. Só a lan0 vai para o servidor.
ip -n "$client" link add eth0 type veth peer name lan0
ip -n "$client" link set lan0 netns "$server"
ip -n "$client" link set eth0 address 02:00:00:00:00:10
ip -n "$client" addr add 192.0.2.10/24 dev eth0
ip -n "$client" addr add 192.0.2.20/24 dev eth0
ip -n "$server" addr add 192.0.2.1/24 dev lan0
ip -n "$client" -6 addr add 2001:db8:1::10/32 dev eth0 nodad
ip -n "$server" -6 addr add 2001:db8:2::1/32 dev lan0 nodad
ip -n "$client" link set eth0 up
ip -n "$server" link set lan0 up

firewall() { ip netns exec "$server" nft "$@"; }
check_ping() { ip netns exec "$client" ping -n -c 1 -W 2 192.0.2.1 >/dev/null; }

# Política anterior do servidor descartável. O backup fica em memória.
firewall -f - <<'NFT'
create table inet guardiao
add chain inet guardiao input { type filter hook input priority 0; policy accept; }
add rule inet guardiao input ip saddr 192.0.2.10 counter accept comment "anterior"
NFT
backup=$(firewall -s list table inet guardiao)
replace='delete table inet guardiao'
candidate="$replace"$'\n'"$plan"
restore="$replace"$'\n'"$backup"
check_ping
firewall --check -f - <<<"$candidate"
firewall --check -f - <<<"$restore"
check_ping

# Simula ausência de confirmação. A VM deve recuperar a política em 15 s.
ip netns exec "$server" bash -c 'trap "" HUP; sleep 15; nft -f -' <<<"$restore" &
watchdog=$!
firewall -f - <<<"$candidate"
if check_ping; then
    echo "O ping deveria ter sido bloqueado." >&2
    exit 1
else
    [[ $? == 1 ]] || { echo "Erro ao executar o ping." >&2; exit 1; }
fi

ip netns exec "$client" python3 -I - <<'PY'
import errno
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.sendto(b"guardiao", ("192.0.2.1", 5353))

# A porta está fechada. Só o cliente liberado recebe a recusa TCP do servidor.
for src, dst, port, allowed in [
    ("192.0.2.20", "192.0.2.1", 8080, True),
    ("192.0.2.10", "192.0.2.1", 8080, False),
    ("2001:db8:1::10", "2001:db8:2::1", 8443, False),
]:
    family = socket.AF_INET6 if ":" in src else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as client:
        client.settimeout(1.5)
        client.bind((src, 0))
        result = client.connect_ex((dst, port))
        expected = {errno.ECONNREFUSED} if allowed else {errno.EAGAIN, errno.ETIMEDOUT}
        if result not in expected:
            raise SystemExit(f"Resposta TCP inesperada para {src} ({result})")
PY

# Confirmar o descarte pelo contador evita confundir falha de rede com bloqueio.
firewall -j list chain inet guardiao input | python3 -I -c '
import json, sys
pending = {"bloqueia-ping", "bloqueia-lan", "bloqueia-web", "bloqueia-v6", "libera-admin"}
for item in json.load(sys.stdin)["nftables"]:
    rule = item.get("rule", {})
    expr = rule.get("expr", [])
    action = "accept" if rule.get("comment") == "libera-admin" else "drop"
    if any(action in e for e in expr) and any(e.get("counter", {}).get("packets", 0) > 0 for e in expr):
        pending.discard(rule.get("comment"))
if pending:
    sys.exit("Sem decisão registrada em " + ", ".join(sorted(pending)))
'
firewall -j list chain inet guardiao input
wait "$watchdog"
watchdog=
[[ $(firewall -s list table inet guardiao) == "$backup" ]] || {
    echo "O conteúdo restaurado difere do backup." >&2
    exit 1
}
check_ping
echo "OK — ICMP, MAC/UDP, exceção TCP, IPv6, reversão e ping restaurado." >&2
