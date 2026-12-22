#!/usr/bin/env bash
# Biblioteca de teste. O chamador usa set -euo pipefail e trap stop_lab EXIT.

server_exec() { ip netns exec "$server" "$@"; }

remote() {
    ip netns exec "$client" ssh -F /dev/null -T -p 2222 -i "$lab/id" \
        -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=3 \
        -o ControlMaster=no -o ControlPath=none -o StrictHostKeyChecking=yes \
        -o GlobalKnownHostsFile=/dev/null -o UserKnownHostsFile="$lab/known_hosts" \
        root@192.0.2.1 "$@"
}

start_lab() {
    [[ $EUID == 0 ]] || { echo "Execute o laboratório com sudo." >&2; return 1; }
    lab=$(mktemp -d /run/guardiao-ssh.XXXXXXXX)
    local suffix=${lab##*.} daemon=/usr/sbin/sshd deb
    server="gs-$suffix"
    client="gc-$suffix"
    export lab client server
    lab_namespaces=()
    lab_run_sshd=0

    # No Ubuntu mínimo, usar o pacote da distribuição sem instalar um serviço.
    if [[ ! -x $daemon ]]; then
        # Permitir a travessia pelo _apt apenas enquanto a pasta não contém chaves.
        install -d -m 700 -o _apt "$lab/debs"
        chmod 711 "$lab"
        (
            cd "$lab/debs"
            apt-get -qq download openssh-server libwrap0
        )
        chmod 700 "$lab"
        for deb in "$lab"/debs/*.deb; do
            dpkg-deb -x "$deb" "$lab/pkg"
        done
        daemon="$lab/pkg/usr/sbin/sshd"
    fi

    ssh-keygen -q -t ed25519 -N '' -f "$lab/host"
    ssh-keygen -q -t ed25519 -N '' -f "$lab/id"
    echo "[192.0.2.1]:2222 $(<"$lab/host.pub")" > "$lab/known_hosts"
    cat > "$lab/config" <<EOF
ListenAddress 192.0.2.1:2222
PidFile $lab/sshd.pid
HostKey $lab/host
AuthorizedKeysFile $lab/id.pub
AuthenticationMethods publickey
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
AllowUsers root
DisableForwarding yes
PermitTTY no
EOF

    # Apenas o servidor verá estes dois arquivos através de montagens privadas.
    printf 'root:x:0:0:root:%s:/bin/bash\nsshd:x:65534:65534:sshd:/nonexistent:/usr/sbin/nologin\n' \
        "$lab" > "$lab/passwd"
    echo 'root:*:20000:0:99999:7:::' > "$lab/shadow"
    if [[ ! -d /run/sshd ]]; then
        mkdir -m 755 /run/sshd
        lab_run_sshd=1
    fi

    local ns
    for ns in "$client" "$server"; do
        ip netns add "$ns"
        lab_namespaces+=("$ns")
        ip -n "$ns" link set lo up
    done
    ip -n "$client" link add eth0 type veth peer name lan0
    ip -n "$client" link set lan0 netns "$server"
    ip -n "$client" addr add 192.0.2.10/24 dev eth0
    ip -n "$server" addr add 192.0.2.1/24 dev lan0
    ip -n "$client" link set eth0 up
    ip -n "$server" link set lan0 up

    ip netns exec "$server" unshare --mount --propagation private bash -ec '
        mount --bind "$lab/passwd" /etc/passwd
        mount --bind "$lab/shadow" /etc/shadow
        if [[ -d $lab/pkg ]]; then
            lib=$(find "$lab/pkg" -name libwrap.so.0 -print -quit)
            export LD_LIBRARY_PATH=${lib%/*}
        fi
        exec "$1" -D -e -f "$lab/config"
    ' bash "$daemon" 2>"$lab/sshd.log" &
    sshd_pid=$!
    export sshd_pid
    for _ in {1..50}; do
        kill -0 "$sshd_pid" 2>/dev/null || break
        if [[ -e $lab/sshd.pid ]] && remote true 2>/dev/null; then
            return 0
        fi
        sleep 0.1
    done
    cat "$lab/sshd.log" >&2
    return 1
}

stop_lab() {
    [[ ${lab:-} =~ ^/run/guardiao-ssh\.[[:alnum:]]{8}$ && -d $lab ]] || return 0
    local ns pid
    for ns in "${lab_namespaces[@]}"; do
        while read -r pid; do
            kill "$pid" 2>/dev/null || true
        done < <(ip netns pids "$ns")
        ip netns del "$ns"
    done
    if [[ -n ${sshd_pid:-} ]]; then
        wait "$sshd_pid" 2>/dev/null || true
    fi
    if [[ $lab_run_sshd == 1 ]]; then
        rmdir /run/sshd || true
    fi
    rm -rf -- "$lab"
}
