"""Histórico e retenção manual das transações locais do Guardião."""

import json
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import deploy, recovery

FILES = {
    "before.nft", "candidate.nft", "expected.nft", "restore.nft",
    "counters.json", "recover.py", "meta.json", "audit.jsonl",
}
FINISHED = {
    "confirmed": "aprovada anterior",
    "restored": "revertida",
    "discarded-at-boot": "descartada na inicialização",
}


@dataclass(frozen=True)
class Entry:
    folder: Path
    utc: str
    status: str
    finished: bool = False


def _check_folder(folder: Path) -> set[str]:
    """O lock cobre a varredura e a limpeza. Não atravessar links nem subdiretórios."""
    owner = folder.parent.stat().st_uid
    info = folder.lstat()
    if not stat.S_ISDIR(info.st_mode) or os.path.ismount(folder) or info.st_uid != owner:
        raise ValueError("pasta insegura")
    if os.name == "posix" and info.st_mode & 0o022:
        raise ValueError("pasta gravável por terceiros")
    names = set()
    for path in folder.iterdir():
        info = path.lstat()
        if (path.name not in FILES or not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1 or info.st_uid != owner
                or (os.name == "posix" and info.st_mode & 0o022)):
            raise ValueError("arquivo inesperado")
        names.add(path.name)
    return names


def _audit(folder: Path) -> tuple[str, list[str]]:
    dates, events = [], []
    with (folder / "audit.jsonl").open(encoding="utf-8") as stream:
        for line in stream:
            row = json.loads(line)
            if not isinstance(row, dict) or not isinstance(row.get("event"), str):
                raise ValueError("evento inválido")
            date = datetime.fromisoformat(row.get("utc", ""))
            if date.tzinfo is None:
                raise ValueError("data sem fuso horário")
            dates.append(date.astimezone(timezone.utc))
            events.append(row["event"])
    if not events or events[0] != "prepared":
        raise ValueError("preparação ausente")
    # A falha ao cancelar o timer pode ser registrada depois da decisão final.
    if events[-1] == "timer-stop-error":
        events.pop()
    return dates[0].isoformat(timespec="microseconds"), events


def _complete(folder: Path, scope: str) -> bool:
    """Só considerar para exclusão backups identificáveis no formato conhecido."""
    meta = recovery.read_json(folder / "meta.json")
    counters = json.loads((folder / "counters.json").read_text(encoding="utf-8"))
    before = (folder / "before.nft").read_text(encoding="utf-8")
    marker = f'comment "guardiao:{folder.name}"'
    return (
        meta.get("scope", "input") == scope and meta.get("had_table") is bool(before)
        and isinstance(meta.get("peer"), dict) and isinstance(meta.get("boot"), str)
        and (isinstance(counters, dict) and isinstance(counters.get("nftables"), list)
             if before else counters is None)
        and (folder / "restore.nft").read_text(encoding="utf-8") == recovery.delete_table(scope) + before
        and (folder / "recover.py").stat().st_size > 0
        and marker in (folder / "candidate.nft").read_text(encoding="utf-8")
        and marker in (folder / "expected.nft").read_text(encoding="utf-8")
    )


def _entry(folder: Path, state: dict, scope: str) -> Entry:
    protected = {state["approved"]: "aprovada atual", state["pending"]: "pendente"}
    status = protected.get(folder.name)
    utc = ""
    try:
        names = _check_folder(folder)
        utc, events = _audit(folder)
        if names != FILES or not _complete(folder, scope):
            raise ValueError("transação incompleta")
        if status:
            return Entry(folder, utc, status)
        final = events[-1]
        if final in FINISHED and all(e in ("applied", "recovery-error") for e in events[1:-1]):
            return Entry(folder, utc, FINISHED[final], finished=True)
        return Entry(folder, utc, "tentativa sem conclusão")
    except (OSError, ValueError, TypeError, OverflowError, RecursionError):
        label = f"{status} (revisar)" if status else "incompleta ou inválida"
        return Entry(folder, utc, label)


def _entries(root: Path, state: dict, scope: str) -> list[Entry]:
    ids = {p.name for p in root.iterdir() if re.fullmatch("[0-9a-f]{32}", p.name)}
    ids.update(change for change in (state["approved"], state["pending"]) if change)
    rows = [_entry(root / change, state, scope) for change in ids]
    return sorted(rows, key=lambda row: (row.utc, row.folder.name), reverse=True)


def show(scope: str = "input") -> str:
    root, _ = deploy._context(scope)
    with recovery.locked(root) as state:
        rows = _entries(root, state, scope)
        lines = ["CRIAÇÃO (UTC)\tID\tESTADO"]
        lines.extend(f"{row.utc or '—'}\t{row.folder.name}\t{row.status}" for row in rows)
        return "\n".join(lines) if rows else "Nenhuma transação registrada."


def prune(*, keep: int = 10, execute: bool = False, scope: str = "input") -> str:
    if type(keep) is not int or keep < 1:
        raise ValueError("use --keep com um inteiro de pelo menos 1")
    root, _ = deploy._context(scope)
    with recovery.locked(root) as state:
        finished = [row for row in _entries(root, state, scope) if row.finished]
        targets = finished[keep:]
        if not targets:
            return "Nenhuma transação a remover."
        if not (root / "state.json").is_file():
            raise ValueError("state.json ausente, limpeza cancelada")
        if execute:
            for row in targets:
                # Somente os oito nomes verificados. Nunca remover uma árvore recursivamente.
                for name in FILES:
                    (row.folder / name).unlink()
                row.folder.rmdir()
        title = "Transações removidas" if execute else "Simulação — transações a remover com --execute"
        return "\n".join([title, *(f"{row.utc}\t{row.folder.name}\t{row.status}" for row in targets)])
