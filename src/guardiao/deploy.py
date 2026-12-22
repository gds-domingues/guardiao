"""Aplicação com confirmação por outro transporte SSH e recuperação via systemd."""

import os
import re
import sys
import time
import uuid
from pathlib import Path

from . import nft, recovery
from .management import preflight
from .policy import Rule
from .session import current_ticks, verified_session

SYSTEMCTL = "/usr/bin/systemctl"
PYTHON = "/usr/bin/python3"


def _context(scope: str = "input") -> tuple[Path, str | None]:
    if sys.platform != "linux" or os.geteuid() != 0:
        raise ValueError("esta operação exige Linux e privilégios de administrador")
    netns = os.stat("/proc/self/ns/net").st_ino
    namespace = None
    root = Path("/var/lib/guardiao")
    if netns != os.stat("/proc/1/ns/net").st_ino:
        name = recovery.run("/usr/sbin/ip", "netns", "identify").strip()
        if not re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", name):
            raise ValueError("a rede de laboratório precisa de um namespace nomeado")
        namespace = f"/run/netns/{name}"
        if os.stat(namespace).st_ino != netns:
            raise ValueError("o caminho do namespace mudou")
        root = Path(f"/run/guardiao-{name}-{netns}")
    recovery.target(scope)
    # O caminho original continua válido para aprovações da v0.3 e da v0.4.
    for directory in ([root] if scope == "input" else [root, root / scope]):
        directory.mkdir(mode=0o700, exist_ok=True)
        info = directory.lstat()
        if (directory.is_symlink() or not directory.is_dir()
                or info.st_uid != 0 or info.st_mode & 0o077):
            raise ValueError(f"diretório de estado inseguro ({directory})")
    if scope != "input":
        root = root / scope
    return root, namespace


def _unit(change: str) -> str:
    return f"guardiao-rollback-{change}"


def _arm(folder: Path, timeout: int, namespace: str | None, scope: str) -> None:
    properties = [f"--property=NetworkNamespacePath={namespace}"] if namespace else []
    recovery.run("/usr/bin/systemd-run", "--quiet", f"--unit={_unit(folder.name)}",
                 f"--on-active={timeout}s", "--timer-property=AccuracySec=100ms",
                 "--property=Restart=on-failure", "--property=RestartSec=2s",
                 "--property=StartLimitBurst=3", "--property=StartLimitIntervalSec=60s",
                 *properties, PYTHON, "-I", "-S", str(folder / "recover.py"), "recover", scope)
    _check_timer(folder.name)


def _check_timer(change: str) -> None:
    if recovery.run(SYSTEMCTL, "is-active", _unit(change) + ".timer").strip() != "active":
        raise ValueError("temporizador de reversão inativo")


def _disarm(folder: Path) -> None:
    # O estado já foi trocado sob lock. Mesmo se o serviço disparar, o ID é obsoleto.
    try:
        recovery.run(SYSTEMCTL, "stop", "--no-block", _unit(folder.name) + ".timer")
    except (ValueError, OSError) as exc:
        recovery.audit(folder, "timer-stop-error", str(exc))
        print(f"Aviso — não foi possível cancelar o temporizador ({exc})", file=sys.stderr)


def _prepare(root: Path, state: dict, rules: list[Rule], peer: dict,
             scope: str = "input", default: str = "accept") -> tuple[Path, str]:
    before, handle = recovery.inspect_table(scope)
    if before:
        approved = state["approved"]
        if not approved or before != (root / approved / "expected.nft").read_text():
            raise ValueError("a tabela existente não corresponde à última política aprovada pelo Guardião")
    change = uuid.uuid4().hex
    folder = root / change
    folder.mkdir(mode=0o700)
    candidate = nft.render(rules, transaction=change, scope=scope, default=default)
    proposal = recovery.replace_table(handle, candidate, scope)
    table = recovery.target(scope)[:2]
    counters = recovery.run(recovery.NFT, "-j", "list", "table", *table) if before else "null\n"
    recovery.write(folder / "before.nft", before)
    recovery.write(folder / "counters.json", counters)
    recovery.write(folder / "candidate.nft", candidate)
    recovery.write(folder / "restore.nft", recovery.delete_table(scope) + before)
    recovery.write(folder / "recover.py", Path(recovery.__file__).read_text(encoding="utf-8"))
    recovery.save(folder / "meta.json", {
        "scope": scope, "peer": peer, "had_table": bool(before), "previous_handle": handle,
        "netns": os.stat("/proc/self/ns/net").st_ino,
        "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
    })
    recovery.audit(folder, "prepared")
    recovery.batch(proposal, check=True)
    expected = recovery.run("/usr/bin/unshare", "--net", PYTHON, "-I", "-S",
                            str(folder / "recover.py"), "probe", timeout=30)
    if f'comment "guardiao:{change}"' not in expected:
        raise ValueError("o kernel não preservou a identificação da tabela")
    recovery.write(folder / "expected.nft", expected)
    return folder, proposal


def apply(rules: list[Rule], *, admin_ip: str, ssh_port: int, iif: str,
          timeout: int, console_ready: bool, scope: str = "input", default: str = "accept") -> str:
    if not console_ready:
        raise ValueError("confirme o acesso a um console alternativo com --console-ready")
    if not 10 <= timeout <= 900:
        raise ValueError("use --timeout entre 10 e 900 segundos")
    root, namespace = _context(scope)
    with recovery.locked(root) as state:
        if state["pending"]:
            raise ValueError(f"já há uma alteração pendente ({state['pending']})")
        connection, _ = verified_session()
        # SSH termina no próprio host. As cadeias forward não decidem sua entrada.
        local_rules = rules if scope == "input" else []
        peer = preflight(local_rules, admin_ip=admin_ip, ssh_port=ssh_port, iif=iif, connection=connection,
                         default=default if scope == "input" else "accept")
        folder, proposal = _prepare(root, state, rules, peer, scope, default)
        change = folder.name
        meta = recovery.read_json(folder / "meta.json")
        meta["deadline"] = time.monotonic() + timeout
        recovery.save(folder / "meta.json", meta)
        _arm(folder, timeout, namespace, scope)
        try:
            if recovery.inspect_table(scope) != ((folder / "before.nft").read_text(), meta["previous_handle"]):
                raise ValueError("a tabela mudou durante a preparação")
            if time.monotonic() >= meta["deadline"]:
                raise ValueError("prazo esgotado antes da aplicação")
        except (ValueError, OSError):
            _disarm(folder)
            raise
        # Registrar a pendência antes do lote cobre até uma interrupção por SIGKILL.
        pending = state | {"pending": change}
        recovery.save(root / "state.json", pending)
        try:
            recovery.batch(proposal)
            if recovery.snapshot(scope) != (folder / "expected.nft").read_text():
                raise ValueError("o kernel não reproduziu a política proposta")
            _check_timer(change)
            if time.monotonic() >= meta["deadline"]:
                raise ValueError("prazo esgotado durante a aplicação")
            meta["loaded_ticks"] = current_ticks()
            recovery.save(folder / "meta.json", meta)
            recovery.audit(folder, "applied")
        except (ValueError, OSError, KeyboardInterrupt) as exc:
            recovery.restore(root, pending, change, f"falha na aplicação — {exc}", scope)
            _disarm(folder)
            raise
        return change


def _confirm(folder: Path, state: dict, scope: str) -> None:
    meta = recovery.read_json(folder / "meta.json")
    if meta.get("scope", "input") != scope:
        raise ValueError("escopo da transação divergente")
    peer = meta["peer"]
    if ("loaded_ticks" not in meta
            or meta["boot"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip()):
        raise ValueError("aplicação incompleta ou sistema reiniciado")
    connection, started = verified_session()
    new = preflight([], admin_ip=peer["admin_ip"], ssh_port=peer["dport"],
                    iif=peer["iif"], connection=connection)
    if (new["src"], new["dst"]) != (peer["src"], peer["dst"]):
        raise ValueError("a origem e o destino devem coincidir com a sessão inicial")
    if started <= meta["loaded_ticks"] or new["sport"] == peer["sport"]:
        raise ValueError("abra uma nova conexão SSH sem multiplexação após a carga")
    if recovery.snapshot(scope) != (folder / "expected.nft").read_text():
        raise ValueError("a tabela ativa diverge da proposta")
    _check_timer(folder.name)
    if time.monotonic() >= meta["deadline"]:
        raise ValueError("prazo de confirmação expirado")
    # O plano aprovado é candidate.nft dentro da pasta apontada por approved.
    recovery.save(folder.parent / "state.json", state | {"approved": folder.name, "pending": None})
    recovery.audit(folder, "confirmed")


def finish(change: str, *, confirm: bool, scope: str = "input") -> None:
    if not re.fullmatch("[0-9a-f]{32}", change):
        raise ValueError("identificador de transação inválido")
    root, _ = _context(scope)
    with recovery.locked(root) as state:
        if state["pending"] != change:
            raise ValueError("identificador não corresponde à mudança pendente")
        folder = root / change
        if confirm:
            _confirm(folder, state, scope)
        else:
            recovery.restore(root, state, change, "reversão manual", scope)
        _disarm(folder)


def status(scope: str = "input") -> str:
    root, _ = _context(scope)
    with recovery.locked(root) as state:
        approved = state["approved"]
        lines = [f"Escopo — {scope}", f"Diretório — {root}", f"Aprovada — {approved or 'nenhuma'}"]
        if approved:
            lines.append(f"Plano aprovado — {root / approved / 'candidate.nft'}")
        change = state["pending"]
        lines.append(f"Pendente — {change or 'nenhuma'}")
        if change:
            meta = recovery.read_json(root / change / "meta.json")
            if meta.get("boot") != Path("/proc/sys/kernel/random/boot_id").read_text().strip():
                lines.append("Pendência de outra inicialização — confira restore-boot --check pelo console.")
            else:
                lines.append(f"Prazo restante — {max(0, int(meta['deadline'] - time.monotonic()))} s")
        return "\n".join(lines)
