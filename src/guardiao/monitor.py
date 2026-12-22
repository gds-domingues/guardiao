"""Leituras do painel a partir de capturas locais do nft e do journal."""

import heapq
import json
import re
from ipaddress import ip_address
from pathlib import Path

from . import comparison, readings, recovery, storage


def _capture(raw: str, scope: str) -> tuple[str, list[dict]]:
    target = recovery.target(scope)
    label = " ".join(target)
    try:
        data = json.loads(raw, object_pairs_hook=comparison._unique_object)
    except (json.JSONDecodeError, TypeError, RecursionError) as exc:
        raise ValueError(f"JSON inválido para a cadeia {label}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("nftables"), list):
        raise ValueError(f"esperado JSON de nft -j list chain {label}")
    policy = None
    rules = []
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
        if not all(isinstance(key, str) and key for key in location):
            raise ValueError(f"identificação incompleta do objeto {kind}")
        if location != target:
            continue
        if kind == "chain":
            if policy is not None:
                raise ValueError(f"cadeia {label} duplicada")
            policy = obj.get("policy")
            if (policy not in ("accept", "drop") or obj.get("type") != "filter"
                    or obj.get("hook") != target[2] or type(obj.get("prio")) is not int):
                raise ValueError(f"cabeçalho inválido da cadeia {label}")
        else:
            rules.append(obj)
    if policy is None:
        raise ValueError(f"cadeia {label} ausente no JSON")
    return policy, rules


def _rule(obj: dict, warnings: set[str]) -> dict | None:
    expr = obj.get("expr")
    if not isinstance(expr, list) or not expr:
        raise ValueError("regra sem lista de expressões")
    tokens = []
    for part in expr:
        try:
            tokens.append(comparison._expression(part))
        except (ValueError, TypeError, KeyError):
            warnings.add("Há expressões desconhecidas na cadeia.")
            tokens.append("[expressão desconhecida]")
    # O Guardião usa uma regra física separada para limitar apenas o log.
    if tokens[-1].startswith("log prefix ") and "counter" not in tokens:
        return None
    name = obj.get("comment")
    if (not isinstance(name, str) or not re.fullmatch(readings.RULE_ID, name)
            or tokens[-1] not in ("accept", "drop")
            or any(token in ("accept", "drop") for token in tokens[:-1])):
        warnings.add("Regras fora do formato do Guardião foram omitidas dos contadores.")
        return None
    if tokens.count("counter") != 1 or tokens[-2] != "counter":
        raise ValueError(f"contador ausente ou ambíguo na regra {name}")
    counter = expr[-2]["counter"]
    if not isinstance(counter, dict) or any(
        type(counter.get(key)) is not int or counter[key] < 0 for key in ("packets", "bytes")
    ):
        raise ValueError(f"contador inválido na regra {name}")
    match = " ".join(tokens[:-2]) or "Todos os pacotes restantes"
    return {"id": name, "action": tokens[-1], "match": match,
            "packets": counter["packets"], "bytes": counter["bytes"]}


def summarize(raw: str, scope: str, policy_path: Path | None = None) -> dict:
    """Derivar filtros e métricas da captura, mesmo se o plano local falhar."""
    policy, objects = _capture(raw, scope)
    warnings = set()
    rules = []
    ids = set()
    for obj in objects:
        row = _rule(obj, warnings)
        if row is None:
            continue
        if row["id"] in ids:
            raise ValueError(f"id de regra repetido na cadeia ({row['id']})")
        ids.add(row["id"])
        rules.append(row)

    status, diff = "none", ""
    if policy_path is not None:
        try:
            doc, planned = storage.load(policy_path)
            if doc.get("scope", "input") != scope:
                status = "error"
                warnings.add("O escopo da política YAML diverge do escopo selecionado.")
            else:
                diff = comparison.compare(planned, raw, scope=scope, default=doc.get("policy", "accept"))
                status = "different" if diff else "match"
        except (OSError, ValueError, TypeError, OverflowError, RecursionError):
            # Não enviar caminhos locais, trechos de YAML ou erros do sistema ao navegador.
            status = "error"
            warnings.add("Não foi possível comparar a captura com a política YAML.")
    return {"policy": policy, "rules": rules, "comparison": status, "diff": diff,
            "warning": " ".join(sorted(warnings))}


def _event(line: str, scope: str) -> tuple[int, dict] | None:
    entry = json.loads(line, object_pairs_hook=comparison._unique_object)
    if not isinstance(entry, dict) or not isinstance(entry.get("MESSAGE"), str):
        raise ValueError
    row = next(readings.events([line], scope=scope), None)
    if row is None:
        return None
    stamp = entry["__REALTIME_TIMESTAMP"]
    if type(stamp) not in (str, int) or not re.fullmatch(r"[0-9]+", str(stamp)):
        raise ValueError
    event = dict(zip(("time", "src", "dst", "proto", "port", "action", "id"), row))
    # Validar os tokens inteiros antes de agrupar IPs. A leitura textual da CLI
    # pode extrair somente um prefixo válido de um valor corrompido.
    header = entry["MESSAGE"].partition("[")[0]
    for key in ("src", "dst"):
        values = re.findall(rf"\b{key.upper()}=(\S*)", header)
        if values and values != [event[key]]:
            raise ValueError
        if event[key] != "-":
            event[key] = str(ip_address(event[key]))
    return int(stamp), event


def parse_events(raw: str, scope: str) -> tuple[list[dict], int]:
    """Selecionar até 500 registros mais recentes, mesmo em JSONL fora de ordem."""
    recovery.target(scope)
    recent = []
    invalid = 0
    for index, line in enumerate(raw.splitlines()):
        if not line.strip():
            continue
        try:
            parsed = _event(line, scope)
        except (KeyError, ValueError, TypeError, OverflowError, OSError, RecursionError):
            invalid += 1
            continue
        if parsed is not None:
            stamp, event = parsed
            heapq.heappush(recent, (stamp, index, event))
            if len(recent) > 500:
                heapq.heappop(recent)
    return [event for _, _, event in sorted(recent, reverse=True)], invalid
