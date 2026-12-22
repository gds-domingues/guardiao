"""Etapa 3. Ler exportações do nft e do journal sem elevar a CLI."""

import json
import re
from datetime import datetime, timezone

from . import recovery

RULE_ID = r"[a-z][a-z0-9_-]{0,31}"


def counters(stream, *, scope="input"):
    target = recovery.target(scope)
    data = json.load(stream)
    if not isinstance(data, dict) or not isinstance(data.get("nftables"), list):
        raise ValueError(f"esperado JSON de nft -j list chain {' '.join(target)}")
    for item in data["nftables"]:
        rule = item.get("rule", {})
        if (rule.get("family"), rule.get("table"), rule.get("chain")) != target:
            continue
        name = rule.get("comment", "")
        if not re.fullmatch(RULE_ID, name):
            continue
        expr = rule["expr"]
        action = next((a for a in ("accept", "drop") if any(a in e for e in expr)), None)
        counter = next((e["counter"] for e in expr if "counter" in e), None)
        if action and counter:
            yield name, action, counter["packets"], counter["bytes"]


def events(stream, *, scope="input"):
    recovery.target(scope)
    tag = "guardiao:" if scope == "input" else f"guardiao:{scope}:"
    pattern = re.compile(rf"{re.escape(tag)}({RULE_ID}) ")
    for line in stream:
        entry = json.loads(line)
        message = entry.get("MESSAGE")
        if not isinstance(message, str):
            continue
        prefix = pattern.match(message)
        if not prefix:
            continue
        # Uma mensagem ICMP pode conter um pacote original entre colchetes.
        header = message.partition("[")[0]
        data = dict(re.findall(r"\b(SRC|DST|PROTO|DPT)=([a-zA-Z0-9.:-]+)", header))
        timestamp = int(entry["__REALTIME_TIMESTAMP"]) // 1_000_000
        date = datetime.fromtimestamp(timestamp, timezone.utc).isoformat()
        yield (date, data.get("SRC", "-"), data.get("DST", "-"), data.get("PROTO", "-"),
               data.get("DPT", "-"), "drop", prefix[1])


def show(command, stream, *, scope="input"):
    if command == "status":
        print("REGRA\tAÇÃO\tPACOTES\tBYTES")
        rows = counters(stream, scope=scope)
    else:
        print("DATA UTC\tORIGEM\tDESTINO\tPROTO\tPORTA\tAÇÃO\tREGRA")
        rows = events(stream, scope=scope)
    try:
        for row in rows:
            print(*row, sep="\t")
    except (ValueError, AttributeError, TypeError, KeyError, OverflowError) as exc:
        raise ValueError(f"entrada incompatível com {command} ({exc})") from exc
