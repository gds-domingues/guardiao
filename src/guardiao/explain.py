"""Explicar a decisão prevista pela cadeia de entrada descrita no YAML."""

from ipaddress import IPv4Address, IPv6Address, ip_address

from .policy import PROTOCOLS, Rule, validate_iif, validate_mac


def _host(value: str, field: str) -> IPv4Address | IPv6Address:
    if not isinstance(value, str) or "%" in value or "/" in value:
        raise ValueError(f"{field} exige um IP individual sem prefixo ou zona")
    try:
        return ip_address(value)
    except ValueError as exc:
        raise ValueError(f"IP inválido em {field} ({value})") from exc


def explain(
    rules: list[Rule], *, src: str, dst: str, proto: str, dport: int | None = None,
    iif: str | None = None, mac: str | None = None,
) -> str:
    """Percorrer as regras habilitadas até a primeira decisão ou incerteza."""
    source = _host(src, "--src")
    destination = _host(dst, "--dst")
    if source.version != destination.version:
        raise ValueError("origem e destino devem usar a mesma família de IP")
    if proto not in PROTOCOLS:
        raise ValueError("protocolo inválido")
    if proto in ("tcp", "udp"):
        if type(dport) is not int or not 1 <= dport <= 65535:
            raise ValueError("tcp e udp exigem --dport de 1 a 65535")
    else:
        if dport is not None:
            raise ValueError("--dport só é válido para tcp e udp")
        if source.version != (4 if proto == "icmp" else 6):
            raise ValueError("use icmp para IPv4 e icmpv6 para IPv6")
    if iif is not None:
        iif = validate_iif(iif)
    if mac is not None:
        mac = validate_mac(mac)
        if iif == "lo":
            raise ValueError("a interface lo não tem MAC de origem Ethernet")

    lines = []
    for rule in rules:
        if not rule.enabled:
            continue
        reasons = []
        missing = []
        for key, address, network in (("src", source, rule.src), ("dst", destination, rule.dst)):
            if network is not None and address not in network:
                reasons.append(f"{key} {address} fora de {network}")
        for key, actual, expected in (
            ("proto", proto, rule.proto), ("dport", dport, rule.dport),
            ("iif", iif, rule.iif), ("mac", mac, rule.mac),
        ):
            if expected is None:
                continue
            if actual is None:
                missing.append(f"--{key}")
            elif actual != expected:
                reasons.append(f"{key} {actual} (esperado {expected})")

        # Um único filtro divergente já elimina a regra mesmo sem os dados de enlace.
        if reasons:
            lines.append(f"{rule.id} — {', '.join(reasons)}")
        elif missing:
            raise ValueError(f"informe {' e '.join(missing)} para avaliar a regra {rule.id}")
        else:
            lines.append(f"Decisão prevista — {rule.action} (regra {rule.id})")
            break
    else:
        lines.append("Decisão prevista — accept (política padrão)")
    return "\n".join(lines)
