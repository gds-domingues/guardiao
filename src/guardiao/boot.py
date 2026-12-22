"""Restaurar exclusivamente a política aprovada, sem substituir tabelas existentes."""

import re
from pathlib import Path
from uuid import UUID

from . import deploy, nft, policy, recovery

# Reconstruir apenas as decisões do formato v0.3+. A comparação integral após
# renderizar também confere a cadeia, os logs, a ordem e o identificador.
_DECISION = re.compile(
    r"add rule inet guardiao input "
    r'(?:iifname "(?P<iif>[a-zA-Z0-9_.-]+)" )?'
    r"(?:ether saddr (?P<mac>[0-9a-f:]+) )?"
    r"(?:ip6? saddr (?P<src>[0-9a-f:./]+) )?"
    r"(?:ip6? daddr (?P<dst>[0-9a-f:./]+) )?"
    r"(?:meta nfproto ipv[46] )?"
    r"(?:(?:meta l4proto (?P<proto>tcp|udp|icmp|58) )|"
    r"(?:(?P<transport>tcp|udp) dport (?P<dport>[0-9]+) ))?"
    r'counter (?P<action>accept|drop) comment "(?P<id>[a-z0-9_-]+)"'
)


def rebuild(candidate: str, change: str) -> str:
    rows = []
    for line in candidate.splitlines():
        match = _DECISION.fullmatch(line)
        if not match:
            continue
        row = {k: v for k, v in match.groupdict().items() if v is not None}
        if "dport" in row:
            row["dport"] = int(row["dport"])
            row["proto"] = row.pop("transport")
        if row.get("proto") == "58":
            row["proto"] = "icmpv6"
        rows.append(row)
    rules = policy.validate({"version": 1, "rules": rows})
    script = nft.render(rules, transaction=change)
    if script != candidate:
        raise ValueError("plano aprovado inválido ou incompatível com esta versão")
    return script


def _file(folder: Path, name: str) -> Path:
    path = folder / name
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"arquivo da transação ausente ou inválido ({name})")
    return path


def _boot_id() -> str:
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def _check_pending(folder: Path) -> None:
    boot = recovery.read_json(_file(folder, "meta.json")).get("boot")
    if not isinstance(boot, str) or str(UUID(boot)) != boot:
        raise ValueError("identificação da inicialização anterior inválida")
    if boot == _boot_id():
        raise ValueError("mudança pendente nesta inicialização, use confirm ou rollback")


def _restore_approved(folder: Path, current: str, check: bool) -> str:
    script = rebuild(_file(folder, "candidate.nft").read_text(encoding="utf-8"), folder.name)
    expected = _file(folder, "expected.nft").read_text(encoding="utf-8")
    if current and current != expected:
        raise ValueError("tabela inet guardiao divergente, verifique o console")
    preview = recovery.run("/usr/bin/unshare", "--net", deploy.PYTHON, "-I", "-S",
                           recovery.__file__, "preview", data=script, timeout=30)
    if preview != expected or f'comment "guardiao:{folder.name}"' not in preview:
        raise ValueError("ensaio isolado diverge da política aprovada")
    if current:
        if recovery.snapshot() != expected:
            raise ValueError("tabela alterada durante o ensaio, verifique o console")
        return f"Política {folder.name} já ativa."
    recovery.batch(script, check=True)
    if check:
        return f"Política {folder.name} pronta para restaurar."
    # A primeira instrução é create. Uma colisão tardia faz o lote inteiro falhar.
    recovery.batch(script)
    if recovery.snapshot() != expected:
        raise ValueError("tabela restaurada diverge da política aprovada")
    return f"Política {folder.name} restaurada."


def restore(*, check: bool = False) -> str:
    root, _ = deploy._context()
    try:
        with recovery.locked(root) as state:
            pending = state["pending"]
            approved = state["approved"]
            if pending:
                _check_pending(root / pending)
            current = recovery.snapshot()
            if approved:
                result = _restore_approved(root / approved, current, check)
            elif current:
                raise ValueError("tabela inet guardiao existente sem aprovação local")
            else:
                result = "Nenhuma política aprovada. Tabela ausente."
            if check:
                return "Simulação — " + result + (" Pendência antiga será descartada." if pending else "")
            if pending:
                recovery.save(root / "state.json", state | {"pending": None})
                recovery.audit(root / pending, "discarded-at-boot", "pendência de uma inicialização anterior")
                result += f" Pendência {pending} descartada."
            recovery.audit(root, "boot-ok", result)
            return result
    except (OSError, ValueError) as exc:
        if not check:
            recovery.audit(root, "boot-error", str(exc))
        raise
