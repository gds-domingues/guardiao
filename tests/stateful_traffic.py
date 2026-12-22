"""Teste integrado de conntrack. Execute pelo laboratório tests/stateful.sh."""

import ctypes
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

from guardiao.recovery import target


def run(*args, data=""):
    return subprocess.run(args, check=True, input=data, text=True, stdout=subprocess.PIPE).stdout


def switch(fd):
    # os.setns só existe a partir do Python 3.12.
    if hasattr(os, "setns"):
        os.setns(fd, 0x40000000)  # CLONE_NEWNET
    else:
        if ctypes.CDLL(None, use_errno=True).setns(fd, 0x40000000) != 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))


def endpoint(ns, dst, kind):
    """O socket mantém a rede de criação. A CLI e o nft sempre rodam na rede do firewall."""
    family = socket.AF_INET6 if ":" in dst else socket.AF_INET
    with open("/proc/self/ns/net", "rb") as original, open("/run/netns/" + ns, "rb") as other:
        switch(other.fileno())
        try:
            sock = socket.socket(family, kind)
        finally:
            switch(original.fileno())
    sock.settimeout(6)
    return sock


def listener(ns, dst, port):
    sock = endpoint(ns, dst, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((dst, port))
    sock.listen()
    return sock


def exchange(client, server):
    client.sendall(b"A")
    if server.recv(1) != b"A":
        raise RuntimeError("falha na ida TCP")
    server.sendall(b"B")
    if client.recv(1) != b"B":
        raise RuntimeError("falha na volta TCP")


def tcp_echo(left, right, dst, port):
    with listener(right, dst, port) as service, endpoint(left, dst, socket.SOCK_STREAM) as client:
        client.connect((dst, port))
        with service.accept()[0] as server:
            exchange(client, server)


def udp_echo(left, right, dst):
    with endpoint(right, dst, socket.SOCK_DGRAM) as server, endpoint(left, dst, socket.SOCK_DGRAM) as client:
        server.bind((dst, 5353))
        client.connect((dst, 5353))
        for payload in (b"primeira", b"segunda"):
            client.send(payload)
            data, address = server.recvfrom(64)
            server.sendto(data, address)
            if client.recv(64) != payload:
                raise RuntimeError("resposta UDP divergente")


def related(ns, dst):
    # A porta UDP está fechada. O erro ICMP contém o datagrama que originou a resposta.
    with endpoint(ns, dst, socket.SOCK_DGRAM) as client:
        client.connect((dst, 5353))
        client.send(b"teste")
        try:
            client.recv(64)
        except ConnectionRefusedError:
            return
        raise RuntimeError("esperado ICMP de porta inalcançável")


def check_counters(scope):
    data = json.loads(run("nft", "-j", "list", "chain", *target(scope)))
    required = {"new-tcp", "new-udp", "established", "related", "policy-drop"}
    if scope == "input":
        required.add("loopback")
    if scope == "bridge":
        required.add("arp")
    if scope != "routed":
        required.update(("nd-solicit", "nd-advert"))
    for obj in data["nftables"]:
        rule = obj.get("rule", {})
        if any(part.get("counter", {}).get("packets", 0) > 0 for part in rule.get("expr", [])):
            required.discard(rule.get("comment"))
    if required:
        raise RuntimeError(f"contadores sem tráfego em {scope}: {sorted(required)}")


def main(scope, left, edge, right, dst4, dst6):
    current = Path("/proc/self/ns/net")
    if current.samefile("/proc/1/ns/net") or not current.samefile(Path("/run/netns") / edge):
        raise RuntimeError("o teste exige a rede isolada do laboratório")
    family, table, hook = target(scope)
    cli = str(Path(".venv/bin/guardiao").absolute())
    example = f"examples/stateful-{scope}.yaml"
    plan = run(cli, "plan", example)
    # Manter conntrack em uso desde a primeira conexão, antes da troca.
    run("nft", "-f", "-", data=f"""
create table inet vizinha
add chain inet vizinha sentinela
create table {family} {table}
add chain {family} {table} {hook} {{ type filter hook {hook} priority 0; policy accept; }}
add rule {family} {table} {hook} ct state established counter accept
""")
    neighbor = run("nft", "-sn", "list", "table", "inet", "vizinha")
    original = run("nft", "-sn", "list", "table", family, table)
    replace = f"delete table {family} {table}\n"
    run("nft", "--check", "-f", "-", data=replace + plan)
    run("nft", "--check", "-f", "-", data=replace + original)

    with listener(right, dst4, 8081) as service, endpoint(left, dst4, socket.SOCK_STREAM) as client:
        client.connect((dst4, 8081))
        with service.accept()[0] as server:
            exchange(client, server)
            run("nft", "-f", "-", data=replace + plan)
            print(run(cli, "compare", example, "--live"), end="")
            exchange(client, server)
            with endpoint(left, dst4, socket.SOCK_STREAM) as another:
                another.settimeout(1.5)
                try:
                    another.connect((dst4, 8081))
                except TimeoutError:
                    pass
                else:
                    raise RuntimeError("TCP 8081 aceitou uma conexão nova")
            exchange(client, server)

    if scope == "input":
        run("ping", "-n", "-c", "1", "-W", "2", "127.0.0.1")
        related(edge, "192.0.2.10")
    else:
        related(left, dst4)
    if scope == "bridge":
        run("ip", "-n", left, "neigh", "flush", "dev", "eth0")
    # Depois de ativar a política, forçar nova resolução do vizinho IPv6.
    run("ip", "-n", left, "-6", "neigh", "flush", "dev", "eth0")
    for dst in (dst4, dst6):
        tcp_echo(left, right, dst, 8080)
        udp_echo(left, right, dst)
    if scope == "input":
        run("ip", "-6", "neigh", "flush", "dev", "lan0")
        udp_echo(edge, left, "2001:db8:1::10")
    check_counters(scope)
    run("nft", "-f", "-", data=replace + original)
    if (run("nft", "-sn", "list", "table", family, table) != original
            or run("nft", "-sn", "list", "table", "inet", "vizinha") != neighbor):
        raise RuntimeError("a reversão alterou o conteúdo esperado")
    tcp_echo(left, right, dst4, 8081)
    print(f"OK — {scope}, TCP existente e novo, TCP/UDP IPv4 e IPv6, ICMP relacionado e reversão.")


if __name__ == "__main__":
    main(*sys.argv[1:])
