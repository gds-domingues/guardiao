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
TABLE = ("inet", "guardiao")
DELETE = "delete table inet guardiao\n"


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


def inspect_table() -> tuple[str, int | None]:
    """Distinguir ausência de erro e vincular a exclusão à instância da tabela."""
    objects = json.loads(run(NFT, "-j", "list", "tables"))["nftables"]
    for entry in objects:
        table = entry.get("table", {})
        if (table.get("family"), table.get("name")) == TABLE:
            handle = table.get("handle")
            if type(handle) is not int or handle <= 0:
                raise ValueError("o nft não identificou a instância da tabela")
            return run(NFT, "-n", "-s", "list", "table", *TABLE), handle
    return "", None


def snapshot() -> str:
    return inspect_table()[0]


def replace_table(handle: int | None, script: str) -> str:
    if handle is None:
        return script
    return f"delete table inet handle {handle}\n" + script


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


def restore(root: Path, state: dict, change: str, reason: str) -> None:
    """Chamado com o lock adquirido. Nunca desfazer uma transação diferente."""
    if state["pending"] != change:
        raise ValueError("identificador não corresponde à mudança pendente")
    folder = root / change
    meta = read_json(folder / "meta.json")
    if meta.get("boot") != Path("/proc/sys/kernel/random/boot_id").read_text().strip():
        raise ValueError("pendência de outra inicialização, confira restore-boot --check")
    if meta.get("netns") != os.stat("/proc/self/ns/net").st_ino:
        raise ValueError("namespace da transação mudou")
    before = (folder / "before.nft").read_text()
    current, handle = inspect_table()
    if current != before:
        if current != (folder / "expected.nft").read_text():
            raise ValueError("tabela alterada externamente, recuperação requer o console")
        script = replace_table(handle, before)
        batch(script, check=True)
        if inspect_table() != (current, handle):
            raise ValueError("a tabela mudou durante a recuperação")
        batch(script)
    if snapshot() != before:
        raise ValueError("o resultado da reversão diverge do backup")
    save(root / "state.json", state | {"pending": None})
    audit(folder, "restored", reason)


def probe(folder: Path) -> None:
    """Ensaiar a restauração com a candidata realmente instalada em uma rede descartável."""
    if read_json(folder / "meta.json")["netns"] == os.stat("/proc/self/ns/net").st_ino:
        raise ValueError("a rede do ensaio não foi isolada")
    batch((folder / "candidate.nft").read_text())
    expected = snapshot()
    script = (folder / "restore.nft").read_text()
    batch(script, check=True)
    batch(script)
    if not expected or snapshot() != (folder / "before.nft").read_text():
        raise ValueError("o ensaio da reversão não reproduziu a política anterior")
    print(expected, end="")


def watchdog(folder: Path) -> None:
    with locked(folder.parent, wait=True) as state:
        if state["pending"] != folder.name:
            return
        try:
            restore(folder.parent, state, folder.name, "prazo expirado")
        except Exception as exc:
            audit(folder, "recovery-error", str(exc))
            raise


if __name__ == "__main__":
    os.umask(0o077)
    transaction = Path(__file__).resolve().parent
    if sys.argv[1:] == ["probe"]:
        probe(transaction)
    elif sys.argv[1:] == ["recover"]:
        watchdog(transaction)
    elif sys.argv[1:] == ["preview"]:
        if os.stat("/proc/self/ns/net").st_ino == os.stat("/proc/1/ns/net").st_ino:
            sys.exit("prévia sem isolamento de rede")
        batch(sys.stdin.read())
        print(snapshot(), end="")
    else:
        sys.exit("use a CLI do Guardião")
