"""Ensaio manual no Linux. Execute sudo .venv/bin/python tests/dashboard_lab.py."""

import json
import os
import re
import select
import signal
import socket
import subprocess
import sys
import time
from contextlib import contextmanager, suppress
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import ProxyHandler, Request, build_opener

CLI = Path(sys.executable).with_name("guardiao")
POLICY = """version: 1
rules:
  - id: ping-local
    action: accept
    iif: lo
    proto: icmp
"""
EXTRA_RULE = """  - id: dns-local
    action: accept
    iif: lo
    proto: udp
    dport: 53
"""


def install(policy, *, replace=False):
    plan = subprocess.check_output([CLI, "plan", policy], text=True, timeout=10)
    if replace:
        plan = "delete table inet guardiao\n" + plan
    subprocess.run(["nft", "-f", "-"], input=plan, text=True, check=True, timeout=10)


@contextmanager
def running(*args, **options):
    with subprocess.Popen([CLI, *args], stdout=subprocess.PIPE, text=True,
                          start_new_session=True, **options) as proc:
        try:
            yield proc
        finally:
            # Incluir também consultas nft ou journalctl ainda em andamento.
            with suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                with suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()


def check_dashboard(server, changed):
    if not select.select([server.stdout], [], [], 15)[0]:
        raise RuntimeError("o painel não anunciou a URL")
    url = re.fullmatch(r"(http://127\.0\.0\.1:[0-9]+)/#([\w-]+)", server.stdout.readline().strip())
    if not url:
        raise RuntimeError("URL de sessão inválida")
    client = build_opener(ProxyHandler({}))
    request = Request(url[1] + "/api/snapshot", headers={"Authorization": f"Bearer {url[2]}"})

    def wait_for(condition, message):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            with client.open(request, timeout=5) as response:
                scope = json.load(response)["scopes"].get("input")
            if scope and condition(scope):
                return scope
            time.sleep(0.3)
        raise RuntimeError(message)

    first = wait_for(lambda s: s.get("comparison") == "match", "a cadeia inicial diverge do YAML")
    before, = first["rules"]
    if before["id"] != "ping-local" or before["action"] != "accept" or first["diff"]:
        raise RuntimeError("regra inicial inesperada")

    started = int(time.time())
    subprocess.run(["ping", "-n", "-c", "1", "-W", "2", "127.0.0.1"], check=True, timeout=5)

    def counted(scope):
        rule, = scope["rules"]
        packets = rule["packets"] - before["packets"]
        history = scope["history"]
        return (scope["comparison"] == "match" and rule["id"] == "ping-local"
                and packets >= 2 and rule["bytes"] > before["bytes"]
                and sum(row["accept"] for row in history) == packets
                and all(row["drop"] == 0 for row in history)
                and any(started <= row["time"] <= time.time() + 1 and row["accept"] > 0
                        for row in history))

    counted_scope = wait_for(counted, "ping sem incremento nos contadores e no histórico")
    after = counted_scope["rules"][0]
    print(f"Ping registrado — {after['packets'] - before['packets']} pacotes, "
          f"{after['bytes'] - before['bytes']} bytes.")

    # O painel continua comparando a cadeia com o primeiro arquivo.
    install(changed, replace=True)
    final = wait_for(lambda s: s.get("comparison") == "different", "mudança não detectada")
    if "dns-local" not in final["diff"] or not any(r["id"] == "dns-local" for r in final["rules"]):
        raise RuntimeError("a nova regra não aparece na cadeia e no diff")


def lab(directory):
    current = Path("/proc/self/ns/net")
    if (current.samefile("/proc/1/ns/net") or current.samefile(f"/proc/{os.getppid()}/ns/net")
            or {name for _, name in socket.if_nameindex()} != {"lo"}):
        raise RuntimeError("o ensaio exige uma rede descartável com apenas lo")
    subprocess.run(["ip", "link", "set", "lo", "up"], check=True, timeout=5)
    original = directory / "exemplo.yaml"
    changed = directory / "alterado.yaml"
    original.write_text(POLICY, encoding="utf-8")
    changed.write_text(POLICY + EXTRA_RULE, encoding="utf-8")
    install(original)

    # No uso interativo, aplique sudo somente a collect. Aqui o próprio ensaio
    # precisa de root para criar a rede e instalar as duas versões da tabela.
    credentials = {}
    uid = int(os.environ.get("SUDO_UID", 0))
    if uid:
        gid = int(os.environ["SUDO_GID"])
        os.chown(directory, -1, gid)
        directory.chmod(0o710)
        os.chown(original, -1, gid)
        original.chmod(0o640)
        credentials = {"user": uid, "group": gid, "extra_groups": []}

    with running("collect") as collector:
        with running("dashboard", "--live", "--policy", f"input={original}", "--port", "0",
                     stdin=collector.stdout, **credentials) as server:
            collector.stdout.close()
            check_dashboard(server, changed)


def interrupt(signum, frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    if sys.platform != "linux" or os.geteuid() != 0:
        sys.exit("Use sudo .venv/bin/python tests/dashboard_lab.py no Linux.")
    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, interrupt)
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    if len(sys.argv) == 1:
        with subprocess.Popen(["unshare", "--net", sys.executable, __file__, "--isolado"]) as child:
            sys.exit(child.wait())
    if sys.argv[1:] != ["--isolado"]:
        sys.exit("O ensaio não recebe argumentos.")
    with TemporaryDirectory() as tmp:
        lab(Path(tmp))
    print("OK — painel ao vivo, contadores ICMP, histórico e divergência de política.")
