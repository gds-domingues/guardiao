"""Recuperação autônoma. O temporizador usa uma cópia privada e só a biblioteca padrão."""

import json
import os
import re
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

NFT = "/usr/sbin/nft"
# A cópia privada deste módulo deve funcionar sem importar o pacote.
TARGETS = {
    "input": ("inet", "guardiao", "input"),
    "routed": ("inet", "guardiao_route", "forward"),
    "bridge": ("bridge", "guardiao_bridge", "forward"),
}


def target(scope: str = "input") -> tuple[str, str, str]:
    if not isinstance(scope, str) or scope not in TARGETS:
        raise ValueError("scope deve ser input, routed ou bridge")
    return TARGETS[scope]


def delete_table(scope: str = "input") -> str:
    family, table, _ = target(scope)
    return f"delete table {family} {table}\n"


DELETE = delete_table()


def run(*args: str, data: str = "", timeout: int = 10) -> str:
    try:
        result = subprocess.run(args, input=data, text=True, capture_output=True, timeout=timeout,
                                env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"})
    except subprocess.TimeoutExpired as exc:
        raise ValueError(f"tempo esgotado em {args[0]}") from exc
    if result.returncode:
        raise ValueError(f"{args[0]} falhou — {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout


def batch(script: str, *, check: bool = False) -> None:
    flags = ["--check"] if check else []
    run(NFT, *flags, "-f", "-", data=script)


def inspect_table(scope: str = "input") -> tuple[str, int | None]:
    """Distinguir ausência de erro e vincular a exclusão à instância da tabela."""
    selected = target(scope)[:2]
    objects = json.loads(run(NFT, "-j", "list", "tables"))["nftables"]
    for entry in objects:
        table = entry.get("table", {})
        if (table.get("family"), table.get("name")) == selected:
            handle = table.get("handle")
            if type(handle) is not int or handle <= 0:
                raise ValueError("o nft não identificou a instância da tabela")
            return run(NFT, "-n", "-s", "list", "table", *selected), handle
    return "", None


def snapshot(scope: str = "input") -> str:
    return inspect_table(scope)[0]


def replace_table(handle: int | None, script: str, scope: str = "input") -> str:
    family = target(scope)[0]
    if handle is None:
        return script
    return f"delete table {family} handle {handle}\n" + script


def write(path: Path, content: str) -> None:
    """Troca atômica no mesmo sistema de arquivos. mkstemp cria com modo 0600."""
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        Path(name).unlink(missing_ok=True)


def read_json(path: Path) -> dict:
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError(f"campo JSON duplicado em {path.name}")
        return result

    record = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    if not isinstance(record, dict):
        raise ValueError(f"registro inválido em {path.name}")
    return record


def save(path: Path, record: dict) -> None:
    write(path, json.dumps(record, indent=2) + "\n")


def audit(folder: Path, event: str, detail: str = "") -> None:
    row = {"utc": datetime.now(timezone.utc).isoformat(), "event": event, "detail": detail}
    with (folder / "audit.jsonl").open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(row) + "\n")


@contextmanager
def locked(root: Path, *, wait: bool = False):
    import fcntl

    with (root / "lock").open("a") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError as exc:
            raise ValueError("outra operação está em andamento") from exc
        path = root / "state.json"
        if path.is_symlink():
            raise ValueError("link simbólico em state.json")
        state = read_json(path) if path.exists() else {"approved": None, "pending": None}
        if set(state) != {"approved", "pending"}:
            raise ValueError("campos inválidos em state.json")
        for change in state.values():
            if change is None:
                continue
            if not isinstance(change, str) or not re.fullmatch("[0-9a-f]{32}", change):
                raise ValueError("identificador inválido em state.json")
            if (root / change).is_symlink() or not (root / change).is_dir():
                raise ValueError("diretório de transação ausente ou inválido em state.json")
        if state["pending"] and state["pending"] == state["approved"]:
            raise ValueError("transação aprovada e pendente ao mesmo tempo")
        yield state


def restore(root: Path, state: dict, change: str, reason: str, scope: str = "input") -> None:
    """Chamado com o lock adquirido. Nunca desfazer uma transação diferente."""
    if state["pending"] != change:
        raise ValueError("identificador não corresponde à mudança pendente")
    folder = root / change
    meta = read_json(folder / "meta.json")
    if meta.get("scope", "input") != scope:
        raise ValueError("escopo da transação divergente")
    if meta.get("boot") != Path("/proc/sys/kernel/random/boot_id").read_text().strip():
        raise ValueError("pendência de outra inicialização, confira restore-boot --check")
    if meta.get("netns") != os.stat("/proc/self/ns/net").st_ino:
        raise ValueError("namespace da transação mudou")
    before = (folder / "before.nft").read_text()
    current, handle = inspect_table(scope)
    if current != before:
        if current != (folder / "expected.nft").read_text():
            raise ValueError("tabela alterada externamente, recuperação requer o console")
        script = replace_table(handle, before, scope)
        batch(script, check=True)
        if inspect_table(scope) != (current, handle):
            raise ValueError("a tabela mudou durante a recuperação")
        batch(script)
    if snapshot(scope) != before:
        raise ValueError("o resultado da reversão diverge do backup")
    save(root / "state.json", state | {"pending": None})
    audit(folder, "restored", reason)


def probe(folder: Path) -> None:
    """Ensaiar a restauração com a candidata realmente instalada em uma rede descartável."""
    meta = read_json(folder / "meta.json")
    scope = meta.get("scope", "input")
    if meta["netns"] == os.stat("/proc/self/ns/net").st_ino:
        raise ValueError("a rede do ensaio não foi isolada")
    batch((folder / "candidate.nft").read_text())
    expected = snapshot(scope)
    script = (folder / "restore.nft").read_text()
    batch(script, check=True)
    batch(script)
    if not expected or snapshot(scope) != (folder / "before.nft").read_text():
        raise ValueError("o ensaio da reversão não reproduziu a política anterior")
    print(expected, end="")


def watchdog(folder: Path, scope: str = "input") -> None:
    with locked(folder.parent, wait=True) as state:
        if state["pending"] != folder.name:
            return
        try:
            restore(folder.parent, state, folder.name, "prazo expirado", scope)
        except Exception as exc:
            audit(folder, "recovery-error", str(exc))
            raise


if __name__ == "__main__":
    os.umask(0o077)
    transaction = Path(__file__).resolve().parent
    if sys.argv[1:] == ["probe"]:
        probe(transaction)
    elif sys.argv[1:2] == ["recover"] and len(sys.argv) in (2, 3):
        watchdog(transaction, sys.argv[2] if len(sys.argv) == 3 else "input")
    elif sys.argv[1:2] == ["preview"] and len(sys.argv) == 3:
        target(sys.argv[2])
        if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
            sys.exit("prévia sem isolamento de rede")
        batch(sys.stdin.read())
        print(snapshot(sys.argv[2]), end="")
    else:
        sys.exit("use a CLI do Guardião")
