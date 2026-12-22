"""Amostra sintética estável para conhecer a interface sem ler a máquina."""

from datetime import datetime, timezone
from random import Random

from .recovery import TARGETS

# Um recorte de cinco minutos, em UTC. Não misturar estes dados com leituras reais.
END = int(datetime(2026, 6, 18, 14, 30, tzinfo=timezone.utc).timestamp())


def _example(index: int) -> dict:
    rng = Random(70 + index)
    factor = (1, 0.7, 0.45)[index]
    destination = ("192.0.2.1", "192.0.2.25", "192.0.2.80")[index]
    history = []
    for i in range(100):
        accepted = (54, 63, 60, 82, 73, 46, 49, 55, 83, 98, 78, 84, 66, 48, 61, 67, 58, 78, 92, 86)
        blocked = (12, 16, 11, 7, 13, 22, 19, 16, 14, 31, 24, 13, 11, 18, 27, 20, 11, 16, 13, 21)
        history.append({"time": END - 3 * (99 - i),
                        "accept": round(factor * (accepted[i % 20] + rng.randint(-7, 7))),
                        "drop": round(factor * (blocked[i % 20] + rng.randint(-4, 4)))})
    rules = []
    for name, action, match, packets in (
        ("descarta-invalidos", "drop", "ct state invalid", 185),
        ("established", "accept", "ct state established", 122603),
        ("related", "accept", "ct state related", 5048),
        ("ssh-admin", "accept", "ip saddr 192.0.2.10 tcp dport 22", 371),
        ("bloqueia-ssh", "drop", "tcp dport 22", 1612),
        ("bloqueia-smb", "drop", "tcp dport 445", 982),
        ("bloqueia-dns", "drop", "udp dport 53", 688),
        ("policy-drop", "drop", "Todos os pacotes restantes", 995),
    ):
        count = round(factor * packets)
        rules.append({"id": name, "action": action, "match": match, "packets": count,
                      "bytes": count * rng.randint(60, 1000)})
    sources = ["203.0.113.42", "198.51.100.8", "192.0.2.117", "203.0.113.19", "198.51.100.74"]
    pool = [ip for ip, n in zip(sources, (64, 51, 36, 22, 13)) for _ in range(round(n * factor))]
    rng.shuffle(pool)
    events = []
    for i, src in enumerate(pool):
        proto, port, name = (("TCP", "22", "bloqueia-ssh"), ("UDP", "53", "bloqueia-dns"),
                             ("TCP", "445", "bloqueia-smb"), ("TCP", "3389", "policy-drop"))[i % 4]
        stamp = datetime.fromtimestamp(END - 3 - 7 * i, timezone.utc)
        events.append({"time": stamp.isoformat(), "src": src, "dst": destination, "proto": proto,
                       "port": port, "action": "drop", "id": name})
    diff = ""
    if index == 1:
        diff = ('--- ativo\n+++ plano\n@@ -4 +4 @@\n'
                '-ip saddr 192.0.2.10 tcp dport 22 counter accept comment "ssh-admin"\n'
                '+ip saddr 192.0.2.20 tcp dport 22 counter accept comment "ssh-admin"')
    return {"time": END, "history": history, "events": events, "rules": rules, "policy": "drop",
            "comparison": "different" if diff else "match", "diff": diff, "warning": ""}


def example() -> dict:
    return {"mode": "demo", "time": END,
            "scopes": {scope: _example(i) for i, scope in enumerate(TARGETS)}}
