"""Conferir o caminho SSH da administração antes de trocar a política."""

import json
import socket
import subprocess
from dataclasses import replace
from ipaddress import ip_address

from .policy import Rule, network, validate_default, validate_iif


def parse_connection(connection: str) -> dict:
    """Interpretar os quatro campos de SSH_CONNECTION da sessão verificada."""
    parts = connection.split() if isinstance(connection, str) else []
    if len(parts) != 4 or "%" in connection:
        raise ValueError("SSH_CONNECTION ausente ou inválida")
    src, sport, dst, dport = parts
    try:
        source, destination = ip_address(src), ip_address(dst)
    except ValueError as exc:
        raise ValueError("IP inválido em SSH_CONNECTION") from exc
    if source.version != destination.version:
        raise ValueError("famílias de IP incompatíveis em SSH_CONNECTION")
    for port in (sport, dport):
        if not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535:
            raise ValueError("porta inválida em SSH_CONNECTION")
    return {"src": str(source), "dst": str(destination), "sport": int(sport), "dport": int(dport)}


def _check_interface(iif: str, src: str, dst: str) -> None:
    validate_iif(iif)
    try:
        socket.if_nametoindex(iif)
    except OSError as exc:
        raise ValueError(f"interface de administração inexistente ({iif})") from exc
    # O destino da conexão SSH é a origem da rota de resposta.
    try:
        result = subprocess.run(
            ["/usr/sbin/ip", "-j", "route", "get", src, "from", dst],
            check=True, capture_output=True, text=True, timeout=5,
        )
        routes = json.loads(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        raise ValueError(f"não foi possível consultar a rota de retorno para {src}") from exc
    if not isinstance(routes, list) or len(routes) != 1 or not isinstance(routes[0], dict):
        raise ValueError("rota de retorno ausente ou ambígua")
    if routes[0].get("dev") != iif:
        raise ValueError(f"a rota de retorno para {src} não confirma a interface {iif}")


def preflight(
    rules: list[Rule], *, admin_ip: str, ssh_port: int, iif: str, connection: str,
    default: str = "accept",
) -> dict:
    """Testar o primeiro pacote e os seguintes para o IP real da sessão."""
    validate_default(default)
    peer = parse_connection(connection)
    if not isinstance(admin_ip, str) or ip_address(peer["src"]) not in network(admin_ip):
        raise ValueError("a origem da sessão SSH está fora do IP ou CIDR de administração")
    if type(ssh_port) is not int or peer["dport"] != ssh_port:
        raise ValueError("a porta administrativa não corresponde à porta SSH da sessão")
    _check_interface(iif, peer["src"], peer["dst"])

    packet = Rule(id="ssh", action="accept", src=network(peer["src"]), dst=network(peer["dst"]),
                  iif=iif, proto="tcp", dport=ssh_port)
    for state in ("new", "established"):
        segment = replace(packet, state=state)
        for rule in rules:
            if not rule.enabled or not replace(rule, mac=None).covers(segment):
                continue
            if rule.mac is not None:
                raise ValueError(f"não é possível prever o acesso SSH sem o MAC da regra {rule.id}")
            if rule.action != "accept":
                raise ValueError(f"a regra {rule.id} bloquearia a conexão SSH no estado {state}")
            break
        else:
            if default == "drop":
                raise ValueError(f"a política padrão bloquearia a conexão SSH no estado {state}")
    return {**peer, "iif": iif, "admin_ip": admin_ip}
