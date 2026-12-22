"""Comparar a cadeia selecionada com o plano, sem aplicar mudanças."""

import json
import subprocess
from difflib import unified_diff
from ipaddress import ip_network

from . import nft, recovery
from .policy import ICMPV6_TYPES, STATES, Rule, validate_iif, validate_mac

PROTOCOLS = {"1": "icmp", "6": "tcp", "17": "udp", "ipv6-icmp": "58", "icmpv6": "58"}
# Valores individuais da máscara ct_state no nftables. Combinações ficam fora do modelo.
CT_STATES = {1: "invalid", 2: "established", 4: "related", 8: "new", 64: "untracked"}
ICMPV6_NAMES = {name: number for number, name in ICMPV6_TYPES.items()}
ICMPV6_NAMES.update({"mld-listener-reduction": 132, "mld-listener-done": 132})


def read_live(scope: str = "input") -> str:
    command = ("nft", "-j", "list", "chain", *recovery.target(scope))
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=10)
    except FileNotFoundError as exc:
        raise ValueError("nft não encontrado. Use Linux com nftables ou forneça o JSON da cadeia.") from exc
    except subprocess.TimeoutExpired as exc:
        raise ValueError("tempo esgotado ao consultar o nft") from exc
    if result.returncode:
        raise ValueError(f"falha ao consultar a cadeia — {result.stderr.strip()}")
    return result.stdout


def _address(protocol: str, value) -> str:
    if isinstance(value, dict) and set(value) == {"prefix"}:
        prefix = value["prefix"]
        if set(prefix) != {"addr", "len"} or type(prefix["len"]) is not int:
            raise ValueError
        value = f"{prefix['addr']}/{prefix['len']}"
    if not isinstance(value, str) or "%" in value:
        raise ValueError
    net = ip_network(value)
    if net.version != (4 if protocol == "ip" else 6):
        raise ValueError
    return str(net.network_address if net.prefixlen == net.max_prefixlen else net)


def _condition(match: dict) -> str:
    if set(match) != {"op", "left", "right"}:
        raise ValueError
    left, right = match["left"], match["right"]
    if left == {"ct": {"key": "state"}} and match["op"] in ("in", "=="):
        state = CT_STATES.get(right) if type(right) is int else right
        if isinstance(state, str) and state in STATES:
            return f"ct state {state}"
        raise ValueError
    if match["op"] != "==":
        raise ValueError
    for field in ("iifname", "oifname"):
        if left == {"meta": {"key": field}}:
            return f'{field} "{validate_iif(right)}"'
    if left == {"meta": {"key": "l4proto"}}:
        proto = PROTOCOLS.get(str(right), str(right))
        if proto in ("tcp", "udp", "icmp", "58"):
            return f"meta l4proto {proto}"
    if left == {"meta": {"key": "nfproto"}}:
        family = {"2": "ipv4", "10": "ipv6"}.get(str(right), str(right))
        if family in ("ipv4", "ipv6"):
            return f"meta nfproto {family}"
    if set(left) == {"payload"} and set(left["payload"]) == {"protocol", "field"}:
        proto, field = left["payload"]["protocol"], left["payload"]["field"]
        if proto in ("ip", "ip6") and field in ("saddr", "daddr"):
            return f"{proto} {field} {_address(proto, right)}"
        if proto == "ether" and field == "saddr":
            return f"ether saddr {validate_mac(right)}"
        if proto == "ether" and field == "type":
            family = {"2048": "ip", "2054": "arp", "34525": "ip6"}.get(str(right), right)
            if family in ("ip", "arp", "ip6"):
                return f"ether type {family}"
        if proto == "icmpv6" and field == "type":
            number = ICMPV6_NAMES.get(right) if isinstance(right, str) else right
            if type(number) is int and number in ICMPV6_TYPES:
                return f"icmpv6 type {number}"
        if proto in ("tcp", "udp") and field == "dport" and type(right) is int:
            return f"{proto} dport {right}"
    raise ValueError


def _expression(expr: dict) -> str:
    """Aceitar apenas as formas que conseguimos interpretar integralmente."""
    if not isinstance(expr, dict) or len(expr) != 1:
        raise ValueError
    key, value = next(iter(expr.items()))
    if key == "match":
        return _condition(value)
    if key == "counter" and (value is None or (
        isinstance(value, dict) and set(value) <= {"bytes", "packets"}
    )):
        return "counter"
    if key in ("drop", "accept") and value is None:
        return key
    if key == "log" and set(value) == {"prefix"} and isinstance(value["prefix"], str):
        return "log prefix " + json.dumps(value["prefix"])
    if key == "limit" and set(value) == {"rate", "per", "burst"}:
        if (type(value["rate"]) is int and type(value["burst"]) is int
                and value["per"] in ("second", "minute", "hour", "day", "week")):
            return f"limit rate {value['rate']}/{value['per']} burst {value['burst']} packets"
    raise ValueError


def _unique_object(pairs: list[tuple]) -> dict:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("JSON ambíguo com chave repetida")
    return obj


def _active(data: dict, scope: str) -> list[str]:
    target = recovery.target(scope)
    label = " ".join(target)
    if not isinstance(data, dict) or not isinstance(data.get("nftables"), list):
        raise ValueError(f"esperado JSON de nft -j list chain {label}")
    chain = None
    lines = []
    unknown = []
    for item in data["nftables"]:
        if not isinstance(item, dict) or len(item) != 1:
            raise ValueError("objeto nftables inválido")
        kind, obj = next(iter(item.items()))
        if kind not in ("chain", "rule"):
            continue
        if not isinstance(obj, dict):
            raise ValueError(f"objeto {kind} inválido")
        name = obj.get("name" if kind == "chain" else "chain")
        location = obj.get("family"), obj.get("table"), name
        if not all(isinstance(field, str) and field for field in location):
            raise ValueError(f"identificação incompleta do objeto {kind}")
        if location != target:
            continue
        if kind == "chain":
            if chain is not None:
                raise ValueError(f"cadeia {label} duplicada")
            chain = obj
            continue
        expr = obj.get("expr")
        if not isinstance(expr, list) or not expr:
            raise ValueError(f"regra {len(lines) + 1} sem lista de expressões")
        tokens = []
        for index, part in enumerate(expr, 1):
            try:
                tokens.append(_expression(part))
            except (ValueError, TypeError, KeyError):
                unknown.append(f"regra {len(lines) + 1}, expressão {index} — {json.dumps(part)}")
        if "comment" in obj:
            tokens.append("comment " + json.dumps(obj["comment"]))
        lines.append(" ".join(tokens))

    if chain is None:
        raise ValueError(f"cadeia {label} ausente no JSON")
    if unknown:
        raise ValueError("comparação inconclusiva, expressão desconhecida ou inválida\n" + "\n".join(unknown))
    if not all(isinstance(chain.get(k), str) for k in ("type", "hook", "policy")) or (
        type(chain.get("prio")) is not int
    ):
        raise ValueError("a cadeia precisa informar type, hook, prio e policy")
    header = f"type {chain['type']} hook {chain['hook']} priority {chain['prio']}; policy {chain['policy']};"
    return [header, *lines]


def _canonical(line: str) -> str:
    # O nft pode omitir a família implícita do ICMP ao exportar a cadeia.
    return (line.replace("meta nfproto ipv4 meta l4proto icmp", "meta l4proto icmp")
                .replace("meta nfproto ipv6 meta l4proto 58", "meta l4proto 58")
                .replace("ether type ip meta l4proto icmp", "meta l4proto icmp")
                .replace("ether type ip6 meta l4proto 58", "meta l4proto 58"))


def compare(rules: list[Rule], data: str, *, scope: str = "input", default: str = "accept") -> str:
    try:
        active = _active(json.loads(data, object_pairs_hook=_unique_object), scope)
    except json.JSONDecodeError as exc:
        raise ValueError(f"JSON inválido na linha {exc.lineno}, coluna {exc.colno}") from exc
    planned = [nft.chain(scope, default=default), *nft.instructions(rules, scope=scope, default=default)]
    return "\n".join(unified_diff(
        [_canonical(line) for line in active],
        [_canonical(line) for line in planned],
        fromfile="ativo", tofile="plano", lineterm="",
    ))
