"""Etapa 1. Transformar o YAML em regras com campos conhecidos e validados."""

import re
from dataclasses import dataclass, fields
from ipaddress import IPv4Network, IPv6Network, ip_network

from .recovery import target

Network = IPv4Network | IPv6Network
PROTOCOLS = ("tcp", "udp", "icmp", "icmpv6")
STATES = ("new", "established", "related", "invalid", "untracked")
ICMPV6_TYPES = {
    1: "destination-unreachable", 2: "packet-too-big", 3: "time-exceeded", 4: "parameter-problem",
    128: "echo-request", 129: "echo-reply", 130: "mld-listener-query", 131: "mld-listener-report",
    132: "mld-listener-done", 133: "nd-router-solicit", 134: "nd-router-advert",
    135: "nd-neighbor-solicit", 136: "nd-neighbor-advert", 137: "nd-redirect",
    143: "mld2-listener-report",
}


def validate_default(value: str) -> str:
    if value not in ("accept", "drop"):
        raise ValueError("policy deve ser accept ou drop")
    return value


@dataclass(frozen=True)
class Rule:
    id: str
    action: str
    enabled: bool = True
    src: Network | None = None
    dst: Network | None = None
    proto: str | None = None
    dport: int | None = None
    iif: str | None = None
    mac: str | None = None
    oif: str | None = None
    state: str | None = None
    icmpv6_type: int | None = None
    ether_type: str | None = None

    def covers(self, other: "Rule") -> bool:
        """Toda combinação de campos de other já casa com esta regra?"""
        for name in ("iif", "oif", "mac", "proto", "dport", "state", "icmpv6_type", "ether_type"):
            value = getattr(self, name)
            if value is not None and value != getattr(other, name):
                return False
        for mine, theirs in ((self.src, other.src), (self.dst, other.dst)):
            if mine is not None and (
                theirs is None or mine.version != theirs.version or not theirs.subnet_of(mine)
            ):
                return False
        return True


def network(value: str) -> Network:
    # A zona IPv6 deve ir em iif. Só aceitamos prefixos numéricos.
    if "%" in value or ("/" in value and not value.split("/", 1)[1].isdecimal()):
        raise ValueError(f"IP ou CIDR inválido ({value})")
    try:
        return ip_network(value, strict=True)
    except ValueError as exc:
        raise ValueError(f"IP inválido ou bits de host no CIDR ({value})") from exc


def validate_iif(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", value):
        raise ValueError("nome de interface inválido")
    return value


def validate_mac(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", value):
        raise ValueError("MAC inválido, use seis pares hexadecimais separados por dois-pontos")
    if int(value[:2], 16) & 1 or value == "00:00:00:00:00:00":
        raise ValueError("use um MAC unicast de origem válido")
    return value.lower()


def parse_rule(raw: dict, *, scope: str = "input") -> Rule:
    target(scope)
    if not isinstance(raw, dict) or not all(isinstance(k, str) for k in raw):
        raise ValueError("esperado um mapa com campos de texto")
    unknown = set(raw) - {field.name for field in fields(Rule)}
    if unknown:
        raise ValueError(f"campo desconhecido ({', '.join(sorted(unknown))})")
    data = raw.copy()
    for key, value in data.items():
        if key not in ("enabled", "dport", "icmpv6_type") and not isinstance(value, str):
            raise ValueError(f"{key} deve ser texto")
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", data.get("id", "")):
        raise ValueError("id inválido, use até 32 caracteres e comece por a-z")
    if data.get("action") not in ("accept", "drop"):
        raise ValueError("action deve ser accept ou drop")
    if type(data.get("enabled", True)) is not bool:
        raise ValueError("enabled deve ser true ou false")
    if not set(data).intersection({"src", "dst", "proto", "mac", "iif", "oif", "state", "ether_type"}):
        raise ValueError("defina ao menos um filtro")

    proto = data.get("proto")
    if proto is not None and proto not in PROTOCOLS:
        raise ValueError("proto deve ser tcp, udp, icmp ou icmpv6")
    if "state" in data and data["state"] not in STATES:
        raise ValueError("state deve ser new, established, related, invalid ou untracked")
    if "icmpv6_type" in data:
        kind = data["icmpv6_type"]
        if proto != "icmpv6" or type(kind) is not int or kind not in ICMPV6_TYPES:
            raise ValueError("icmpv6_type exige proto icmpv6 e um tipo ICMPv6 suportado")
    if "ether_type" in data:
        if scope != "bridge" or data["ether_type"] != "arp":
            raise ValueError("ether_type aceita apenas arp no escopo bridge")
        if set(data).intersection({"src", "dst", "proto", "state", "dport"}):
            raise ValueError("ARP não admite filtros IP, de transporte ou conntrack")
    if "dport" in data:
        port = data["dport"]
        if proto not in ("tcp", "udp") or type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("dport exige tcp ou udp e inteiro de 1 a 65535")

    family = {"icmp": 4, "icmpv6": 6}.get(proto)
    for key in ("src", "dst"):
        if key in data:
            net = network(data[key])
            if family is not None and net.version != family:
                raise ValueError("famílias de IP incompatíveis entre src, dst ou protocolo")
            family = net.version
            data[key] = net

    if "iif" in data:
        data["iif"] = validate_iif(data["iif"])
    if "oif" in data:
        if scope == "input":
            raise ValueError("oif só é válido em routed ou bridge")
        data["oif"] = validate_iif(data["oif"])
    if scope != "input" and "lo" in (data.get("iif"), data.get("oif")):
        raise ValueError("lo não é uma porta de encaminhamento")
    if "mac" in data:
        data["mac"] = validate_mac(data["mac"])
        if data.get("iif") in (None, "lo"):
            raise ValueError("mac exige iif com uma interface Ethernet da rede local")
    return Rule(**data)


def validate(document: dict) -> list[Rule]:
    if not isinstance(document, dict) or set(document) - {"scope", "policy"} != {"version", "rules"}:
        raise ValueError("informe version, rules e opcionalmente scope e policy")
    default = validate_default(document.get("policy", "accept"))
    scope = document.get("scope", "input")
    target(scope)
    if type(document["version"]) is not int or document["version"] != 1:
        raise ValueError("use version 1")
    if not isinstance(document["rules"], list):
        raise ValueError("rules deve ser uma lista")
    rules = []
    for index, raw in enumerate(document["rules"], 1):
        try:
            rule = parse_rule(raw, scope=scope)
        except ValueError as exc:
            raise ValueError(f"regra {index} — {exc}") from exc
        if default == "drop" and rule.id == "policy-drop":
            raise ValueError("policy-drop é reservado para o descarte padrão")
        for previous in rules:
            if previous.id == rule.id:
                raise ValueError(f"id repetido ({rule.id})")
            if previous.enabled and rule.enabled and previous.covers(rule):
                raise ValueError(f"{rule.id} nunca será avaliada, pois {previous.id} já cobre o filtro")
        rules.append(rule)
    return rules
