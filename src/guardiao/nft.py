"""Etapa 2. Geração determinística do plano, sem executar comandos do sistema."""

from difflib import unified_diff
from uuid import UUID

from .policy import Rule


def match(rule: Rule) -> str:
    parts = []
    if rule.iif:
        parts.append(f'iifname "{rule.iif}"')
    if rule.mac:
        parts.append(f"ether saddr {rule.mac}")
    for key, net in (("saddr", rule.src), ("daddr", rule.dst)):
        if net is not None:
            family = "ip" if net.version == 4 else "ip6"
            address = net.network_address if net.prefixlen == net.max_prefixlen else net
            parts.append(f"{family} {key} {address}")
    if rule.dport is not None:
        parts.append(f"{rule.proto} dport {rule.dport}")
    elif rule.proto:
        if rule.proto in ("icmp", "icmpv6") and not (rule.src or rule.dst):
            family = "ipv4" if rule.proto == "icmp" else "ipv6"
            parts.append(f"meta nfproto {family}")
        protocol = "58" if rule.proto == "icmpv6" else rule.proto
        parts.append(f"meta l4proto {protocol}")
    return " ".join(parts)


CHAIN = "type filter hook input priority 0; policy accept;"


def instructions(rules: list[Rule]) -> list[str]:
    """Uma linha por regra física, incluindo os logs antes dos descartes."""
    lines = []
    for rule in rules:
        if not rule.enabled:
            continue
        start = match(rule)
        if rule.action == "drop":
            # O limite só controla o registro. O descarte ocorre mesmo sem log.
            lines.append(f'{start} limit rate 5/second burst 10 packets log prefix "guardiao:{rule.id} "')
        lines.append(f'{start} counter {rule.action} comment "{rule.id}"')
    return lines


def render(rules: list[Rule], *, transaction: str | None = None) -> str:
    # create falha se já existir uma tabela com o mesmo nome.
    marker = f' {{ comment "guardiao:{UUID(transaction).hex}"; }}' if transaction else ""
    lines = [
        "create table inet guardiao" + marker,
        f"add chain inet guardiao input {{ {CHAIN} }}",
    ]
    lines.extend(f"add rule inet guardiao input {line}" for line in instructions(rules))
    return "\n".join(lines) + "\n"


def changes(before: list[Rule], after: list[Rule]) -> str:
    return "".join(unified_diff(
        render(before).splitlines(keepends=True),
        render(after).splitlines(keepends=True),
        fromfile="anterior.nft",
        tofile="proposto.nft",
    ))
