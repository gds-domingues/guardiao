#!/usr/bin/env bash
# Executar na raiz do projeto com sudo bash tests/remote.sh.
set -euo pipefail
source tests/ssh-lab.sh
for mode in "$@"; do
    [[ $mode == routed || $mode == bridge ]] || { echo "Use routed ou bridge." >&2; exit 2; }
done
cleanup() {
    if [[ -n ${state_dir:-} && $state_dir == "/run/guardiao-$server-$inode" ]]; then
        for folder in "$state_dir"/* "$state_dir"/{bridge,routed}/*; do
            if [[ -d $folder && ${folder##*/} =~ ^[a-f0-9]{32}$ ]]; then
                systemctl stop "guardiao-rollback-${folder##*/}.timer" 2>/dev/null || true
            fi
        done
        rm -rf -- "$state_dir"
    fi
    stop_lab
}
trap cleanup EXIT
start_lab
inode=$(server_exec stat -Lc %i /proc/self/ns/net)
[[ $inode != "$(stat -Lc %i /proc/self/ns/net)" && ! -e /run/guardiao-$server-$inode ]]
state_dir="/run/guardiao-$server-$inode"
cli="$PWD/.venv/bin/guardiao"
printf -v tool '%q' "$cli"
printf -v policy '%q' "$PWD/examples/lab.yaml"
printf -v empty '%q' "$PWD/examples/base.yaml"
flags="--admin-ip 192.0.2.0/24 --ssh-port 2222 --iif lan0 --console-ready --timeout 12"
apply="$tool apply $policy $flags"
other="$tool apply $empty $flags"

reject() {
    local diagnostic
    if diagnostic=$(remote "$1" 2>&1); then
        echo "Comando deveria ser recusado — $1" >&2
        exit 1
    fi
    [[ $diagnostic == *"$2"* ]] || { echo "$diagnostic" >&2; exit 1; }
}
wait_restore() {
    for _ in {1..40}; do
        if grep -q '"event": "restored"' "$state_dir/$1/audit.jsonl"; then
            remote true
            return
        fi
        sleep 0.5
    done
    cat "$state_dir/$1/audit.jsonl" >&2
    exit 1
}
table() { server_exec nft -sn list table inet guardiao; }
pending_id() {
    server_exec python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["pending"])' "$state_dir/state.json"
}

server_exec nft add table inet vizinha
server_exec nft add chain inet vizinha sentinela
sentinel=$(server_exec nft -sn list table inet vizinha)
server_exec nft add table inet guardiao
reject "$apply" "última política aprovada"
server_exec nft delete table inet guardiao
echo 'version: 1
rules: [{id: corta-ssh, action: drop, proto: tcp, dport: 2222}]' > "$lab/risk.yaml"
reject "$tool apply $lab/risk.yaml $flags" "corta-ssh"
echo "OK — tabela sem proprietário e risco de bloqueio do SSH recusados."

# A primeira sessão termina e a CLI já saiu. Nenhum processo cliente aguarda a reversão.
first=$(remote "$apply")
[[ -s $state_dir/$first/expected.nft && ! -s $state_dir/$first/before.nft ]]
reject "$apply" "pendente"
wait_restore "$first"
if table &>/dev/null; then exit 1; fi
echo "OK — expiração sem política anterior e nova conexão SSH."

# Tentar confirmar na mesma conexão e em seguida abrir um transporte novo.
reject "id=\$($apply) && $tool confirm \"\$id\"" "nova conexão SSH"
approved=$(pending_id)
remote "$tool confirm $approved"
previous=$(table)
[[ $previous == *"guardiao:$approved"* ]]
[[ $(stat -c %a "$state_dir/$approved/candidate.nft") == 600 ]]
echo "OK — confirmação somente por outro transporte e plano privado."

manual=$(remote "$other")
reject "$tool rollback $first" "não corresponde"
reject "$tool restore-boot" "pendente nesta inicialização"
[[ $(server_exec "$cli" history) == *"$manual"$'\tpendente'* ]]
# Um evento atrasado de um temporizador antigo deve ser inofensivo.
server_exec /usr/bin/python3 -I -S "$state_dir/$first/recover.py" recover
[[ $(table) == *"guardiao:$manual"* ]]
server_exec "$cli" rollback "$manual"
[[ $(table) == "$previous" ]]
echo "OK — ID obsoleto ignorado e reversão manual pelo console."

# Injetar uma interrupção no próprio processo de teste entre a carga real e a verificação.
# A cópia privada iniciada pelo systemd continua funcionando sem a CLI original.
cat > "$lab/interromper.py" <<'PY'
import os
import signal
from guardiao import cli, recovery

real_batch = recovery.batch

def interrupted(script, *, check=False):
    real_batch(script, check=check)
    if not check:
        os.kill(os.getpid(), signal.SIGKILL)

recovery.batch = interrupted
raise SystemExit(cli.main())
PY
printf -v python '%q' "$PWD/.venv/bin/python"
if remote "$python -I $lab/interromper.py apply $empty $flags"; then
    echo "A CLI deveria ter sido interrompida." >&2
    exit 1
fi
last=$(pending_id)
[[ $last =~ ^[0-9a-f]{32}$ && $(table) == *"guardiao:$last"* ]]
[[ $(<"$state_dir/$last/before.nft") == "$previous" ]]
[[ $(stat -c %a "$state_dir/$last/counters.json") == 600 ]]
grep -q '"counter"' "$state_dir/$last/counters.json"
wait_restore "$last"
[[ $(table) == "$previous" ]]
[[ $(server_exec nft -sn list table inet vizinha) == "$sentinel" ]]
server_exec "$cli" compare examples/lab.yaml --live
echo "OK — recuperação após SIGKILL, contadores salvos e outra tabela preservada."

# A confirmação veio de SSH real. Simular a perda da tabela apenas neste
# namespace, conferindo também se a segunda execução preserva os contadores.
server_exec nft delete table inet guardiao
server_exec "$cli" restore-boot --check
if table &>/dev/null; then exit 1; fi
server_exec "$cli" restore-boot
[[ $(table) == "$previous" ]]
remote true
active=$(server_exec nft -an list table inet guardiao)
server_exec "$cli" restore-boot
[[ $(server_exec nft -an list table inet guardiao) == "$active" ]]
[[ $(server_exec nft -sn list table inet vizinha) == "$sentinel" ]]
echo "OK — plano aprovado por SSH restaurado sem recriar a tabela já ativa."

server_exec "$cli" history
preview=$(server_exec "$cli" prune --keep 1)
[[ $preview == *"$first"* && $preview == *"$manual"* && -d $state_dir/$first ]]
server_exec "$cli" prune --keep 1 --execute
[[ ! -e $state_dir/$first && ! -e $state_dir/$manual ]]
[[ -d $state_dir/$last && -d $state_dir/$approved ]]
server_exec "$cli" compare examples/lab.yaml --live
echo "OK — prévia e limpeza preservaram a aprovada e o backup mais recente."

# O acesso precisa continuar possível durante a aplicação e na próxima conexão.
printf -v strict '%q' "$PWD/examples/stateful-input.yaml"
for state in new established; do
    printf 'version: 1\npolicy: drop\nrules: [{id: parcial, action: accept, state: %s}]\n' "$state" > "$lab/partial.yaml"
    missing=new
    if [[ $state == new ]]; then missing=established; fi
    reject "$tool apply $lab/partial.yaml $flags" "estado $missing"
    [[ $(table) == "$previous" ]]
done
approved=$(remote "$tool apply $strict $flags")
remote "$tool confirm $approved"
server_exec "$cli" compare examples/stateful-input.yaml --live
previous=$(table)
[[ $previous == *"policy drop"* ]]
next=$(remote "$other")
wait_restore "$next"
[[ $(table) == "$previous" ]]
server_exec nft delete table inet guardiao
server_exec "$cli" restore-boot
server_exec "$cli" compare examples/stateful-input.yaml --live
remote true
echo "OK — política restritiva, SSH novo e estabelecido, expiração e restauração."

# Repetir a aplicação em tabelas de encaminhamento escolhidas pelo laboratório.
# TCP 2222 em forward não deve impedir a conexão de administração local.
for mode in "$@"; do
    family=inet
    name=guardiao_route
    if [[ $mode == bridge ]]; then
        family=bridge
        name=guardiao_bridge
    fi
    printf -v example '%q' "$PWD/examples/stateful-$mode.yaml"
    scoped="$tool apply $example $flags"
    printf 'scope: %s\n' "$mode" > "$lab/$mode.yaml"
    cat "$lab/risk.yaml" >> "$lab/$mode.yaml"
    alternative="$tool apply $lab/$mode.yaml $flags"

    server_exec nft add table "$family" "$name"
    reject "$scoped" "última política aprovada"
    server_exec nft delete table "$family" "$name"
    accepted=$(remote "$scoped")
    reject "$tool confirm $accepted" "não corresponde"
    remote "$tool confirm $accepted --scope $mode"
    server_exec "$cli" compare "examples/stateful-$mode.yaml" --live
    old=$(server_exec nft -sn list table "$family" "$name")

    temp=$(remote "$alternative")
    remote true
    server_exec "$cli" rollback "$temp" --scope "$mode"
    [[ $(server_exec nft -sn list table "$family" "$name") == "$old" ]]
    timed=$(remote "$alternative")
    wait_restore "$mode/$timed"
    [[ $(server_exec nft -sn list table "$family" "$name") == "$old" ]]
    server_exec nft delete table "$family" "$name"
    server_exec "$cli" restore-boot --scope "$mode" --check
    server_exec "$cli" restore-boot --scope "$mode"
    server_exec "$cli" compare "examples/stateful-$mode.yaml" --live
    [[ $(server_exec "$cli" history --scope "$mode") == *"$accepted"$'\taprovada atual'* ]]
    server_exec "$cli" prune --scope "$mode" --keep 1 --execute
    [[ -d $state_dir/$mode/$accepted && -d $state_dir/$mode/$timed && ! -e $state_dir/$mode/$temp ]]
    [[ $(table) == "$previous" && -d $state_dir/$approved && -d $state_dir/$last ]]
    [[ $(server_exec nft -sn list table inet vizinha) == "$sentinel" ]]
    echo "OK — $mode, confirmação SSH, reversão manual e por prazo, boot e histórico independentes."
done
