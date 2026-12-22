"""Etapa 2. Geração determinística do plano, sem executar comandos do sistema."""

from difflib import unified_diff
from uuid import UUID

from .policy import Rule, validate_default
from .recovery import target


def match(rule: Rule, *, scope: str = "input") -> str:
    parts = []
    if rule.iif:
        parts.append(f'iifname "{rule.iif}"')
    if rule.oif:
        if scope == "input":
            raise ValueError("oif não é válido em input")
        parts.append(f'oifname "{rule.oif}"')
    if rule.mac:
        parts.append(f"ether saddr {rule.mac}")
    if rule.ether_type:
        parts.append(f"ether type {rule.ether_type}")
    for key, net in (("saddr", rule.src), ("daddr", rule.dst)):
        if net is not None:
            family = "ip" if net.version == 4 else "ip6"
            address = net.network_address if net.prefixlen == net.max_prefixlen else net
            parts.append(f"{family} {key} {address}")
    if rule.state:
        parts.append(f"ct state {rule.state}")
    if rule.icmpv6_type is not None:
        parts.append(f"icmpv6 type {rule.icmpv6_type}")
    elif rule.dport is not None:
        parts.append(f"{rule.proto} dport {rule.dport}")
    elif rule.proto:
        if rule.proto in ("icmp", "icmpv6") and not (rule.src or rule.dst):
            if scope == "bridge":
                parts.append("ether type ip" if rule.proto == "icmp" else "ether type ip6")
            else:
                parts.append("meta nfproto ipv4" if rule.proto == "icmp" else "meta nfproto ipv6")
        protocol = "58" if rule.proto == "icmpv6" else rule.proto
        parts.append(f"meta l4proto {protocol}")
    return " ".join(parts)


def chain(scope: str = "input", *, default: str = "accept") -> str:
    return f"type filter hook {target(scope)[2]} priority 0; policy {validate_default(default)};"


CHAIN = chain()


def instructions(rules: list[Rule], *, scope: str = "input", default: str = "accept") -> list[str]:
    """Uma linha por regra física, incluindo os logs antes dos descartes."""
    target(scope)
    prefix = "guardiao:" if scope == "input" else f"guardiao:{scope}:"
    lines = []
    for rule in rules:
        if not rule.enabled:
            continue
        start = match(rule, scope=scope)
        if rule.action == "drop":
            # O limite só controla o registro. O descarte ocorre mesmo sem log.
            lines.append(f'{start} limit rate 5/second burst 10 packets log prefix "{prefix}{rule.id} "')
        lines.append(f'{start} counter {rule.action} comment "{rule.id}"')
    if validate_default(default) == "drop":
        # Manter o descarte visível mesmo quando nenhuma regra do YAML casar.
        lines.append(f'limit rate 5/second burst 10 packets log prefix "{prefix}policy-drop "')
        lines.append('counter drop comment "policy-drop"')
    return lines


def render(rules: list[Rule], *, transaction: str | None = None, scope: str = "input",
           default: str = "accept") -> str:
    # create falha se já existir uma tabela com o mesmo nome.
    marker = f' {{ comment "guardiao:{UUID(transaction).hex}"; }}' if transaction else ""
    family, table, hook = target(scope)
    name = f"{family} {table} {hook}"
    lines = [
        f"create table {family} {table}" + marker,
        f"add chain {name} {{ {chain(scope, default=default)} }}",
    ]
    lines.extend(f"add rule {name} {line}" for line in instructions(rules, scope=scope, default=default))
    return "\n".join(lines) + "\n"


def changes(before: list[Rule], after: list[Rule], *, scope: str = "input",
            old_default: str = "accept", default: str = "accept") -> str:
    return "".join(unified_diff(
        render(before, scope=scope, default=old_default).splitlines(keepends=True),
        render(after, scope=scope, default=default).splitlines(keepends=True),
        fromfile="anterior.nft",
        tofile="proposto.nft",
    ))
