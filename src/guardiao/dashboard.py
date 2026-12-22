"""Coleta em processo separado e publicação de instantâneos de leitura."""

import json
import os
import sys
import threading
import time
from pathlib import Path

from . import monitor, recovery, webserver

INTERVAL = 3
MAX_FILE = 8 * 1024 * 1024
MAX_FRAME = 4 * MAX_FILE


def collect() -> dict:
    """O coletor não abre sockets HTTP nem recebe caminhos ou comandos do servidor."""
    chains = {}
    for scope, target in recovery.TARGETS.items():
        try:
            chains[scope] = recovery.run(recovery.NFT, "-j", "list", "chain", *target, timeout=3)
        except (OSError, ValueError):
            chains[scope] = None
    try:
        journal = recovery.run("/usr/bin/journalctl", "-k", "--no-pager", "-o", "json",
                               "--output-fields=MESSAGE", "--grep=^guardiao:", "-n", "500", timeout=3)
    except (OSError, ValueError):
        journal = None
    return {"time": int(time.time()), "chains": chains, "journal": journal}


def paths(values: list[str] | None) -> dict[str, Path]:
    result = {}
    for value in values or ():
        prefix, sep, path = value.partition("=")
        scope = prefix if sep else "input"
        recovery.target(scope)
        if scope in result:
            raise ValueError(f"mais de um arquivo para {scope}")
        result[scope] = Path(path if sep else prefix)
    return result


def read_file(path: Path) -> str:
    with path.open("rb") as stream:
        data = stream.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise ValueError(f"{path} excede 8 MiB")
    return data.decode("utf-8-sig")


def history(previous: dict, current: dict, when: int) -> list[dict]:
    """Uma troca de regras ou reinício de contador abre uma nova série."""
    if not previous or not 0 < when - previous["time"] <= INTERVAL * 3:
        return []
    old, new = previous["rules"], current["rules"]
    if len(old) != len(new) or previous["policy"] != current["policy"]:
        return []
    step = {"time": when, "accept": 0, "drop": 0}
    for a, b in zip(old, new):
        if any(a[key] != b[key] for key in ("id", "action", "match")):
            return []
        if b["packets"] < a["packets"] or b["bytes"] < a["bytes"]:
            return []
        step[b["action"]] += b["packets"] - a["packets"]
    return [p for p in previous["history"] if p["time"] > when - 300] + [step]


def snapshot(frame: dict, policies: dict, previous: dict | None = None) -> dict:
    """Um erro em uma cadeia não deve retirar os dados das demais."""
    live = previous is not None
    when, chains, journal = frame["time"], frame["chains"], frame["journal"]
    if (type(when) is not int or not 0 < when < 253402300800 or not isinstance(chains, dict)
            or (journal is not None and not isinstance(journal, str))):
        raise ValueError("formato de coleta inválido")
    scopes = {}
    for scope in (recovery.TARGETS if live else chains):
        raw = chains.get(scope)
        try:
            if not isinstance(raw, str):
                raise ValueError("cadeia indisponível")
            data = monitor.summarize(raw, scope, policies.get(scope))
        except (ValueError, TypeError, RecursionError, OverflowError):
            if not live:
                raise
            data = {"policy": None, "rules": [], "comparison": "error", "diff": "",
                    "warning": "Cadeia indisponível. Confira o suporte do kernel, a tabela e as permissões."}
        prior = (previous or {}).get("scopes", {}).get(scope)
        data["history"] = history(prior, data, when) if data["policy"] else []
        data["time"] = when
        data["events"], invalid = monitor.parse_events(journal or "", scope)
        if invalid:
            data["warning"] += f" Linhas de eventos inválidas ignoradas — {invalid}."
        if live and journal is None:
            data["warning"] += " Journal indisponível ou sem registros do Guardião."
        scopes[scope] = data
    return {"mode": "live" if live else "capture", "time": when, "scopes": scopes}


class Feed:
    """Publicar cada coleta de uma só vez, sem executar consultas por requisição."""

    def __init__(self, initial: dict):
        self.latest = initial
        self.updated = time.monotonic()

    def get(self) -> dict:
        value = self.latest
        if value["mode"] == "live" and time.monotonic() - self.updated > INTERVAL * 4:
            return {"notice": "Coleta atrasada. Exibindo a última leitura recebida.", **value}
        return value

    def follow(self, stream, policies: dict) -> None:
        try:
            while True:
                frame = read_frame(stream)
                self.latest = snapshot(frame, policies, self.latest)
                self.updated = time.monotonic()
        except (ValueError, OSError, EOFError):
            self.latest = {**self.latest, "notice": "Coleta interrompida. Exibindo a última leitura recebida."}


def read_frame(stream) -> dict:
    line = stream.readline(MAX_FRAME + 1)
    if not line:
        raise EOFError
    if len(line) <= MAX_FRAME:
        try:
            frame = json.loads(line)
            if isinstance(frame, dict) and {"time", "chains", "journal"} <= frame.keys():
                return frame
        except (ValueError, RecursionError):
            pass
    raise ValueError("entrada inválida para --live, use guardiao collect | guardiao dashboard --live")


def start(args) -> Feed:
    policies = paths(args.policy)
    if args.events and not args.capture:
        raise ValueError("--events requer --capture")
    if args.live:
        if sys.stdin.isatty():
            raise ValueError("conecte o coletor com guardiao collect | guardiao dashboard --live")
        try:
            frame = read_frame(sys.stdin.buffer)
        except EOFError as exc:
            raise ValueError("o coletor não enviou dados") from exc
        feed = Feed(snapshot(frame, policies, {}))
        threading.Thread(target=feed.follow, args=(sys.stdin.buffer, policies), daemon=True).start()
        return feed
    captures = paths(args.capture)
    if policies.keys() - captures.keys():
        raise ValueError("forneça --capture para cada escopo de --policy ou use --live")
    if captures:
        frame = {"time": int(time.time()), "chains": {s: read_file(p) for s, p in captures.items()},
                 "journal": read_file(args.events) if args.events else None}
        return Feed(snapshot(frame, policies))
    from .demo import example
    return Feed(example())


def run(args) -> int:
    try:
        if args.command == "collect":
            if sys.platform != "linux":
                raise ValueError("collect requer Linux com nftables")
            try:
                while True:
                    print(json.dumps(collect(), separators=(",", ":")), flush=True)
                    time.sleep(INTERVAL)
            except BrokenPipeError:
                # Evitar nova tentativa de escrita no pipe ao finalizar o Python.
                with open(os.devnull, "w") as sink:
                    os.dup2(sink.fileno(), sys.stdout.fileno())
                return 0
        if not 0 <= args.port <= 65535:
            raise ValueError("porta deve estar entre 0 e 65535")
        feed = start(args)
        server, url = webserver.make_server(feed.get, args.port)
        with server:
            print(url, flush=True)
            print("Abra o link completo no navegador. Mantenha-o privado. Ctrl+C encerra o painel.",
                  file=sys.stderr, flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0
