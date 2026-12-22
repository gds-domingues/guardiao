"""Restaurar exclusivamente a política aprovada, sem substituir tabelas existentes."""

import re
from pathlib import Path
from uuid import UUID

from . import deploy, nft, policy, recovery

# Reconstruir apenas as decisões do formato v0.3+. A comparação integral após
# renderizar também confere a cadeia, os logs, a ordem e o identificador.
_DECISION = re.compile(
    r'(?:iifname "(?P<iif>[a-zA-Z0-9_.-]+)" )?'
    r'(?:oifname "(?P<oif>[a-zA-Z0-9_.-]+)" )?'
    r"(?:ether saddr (?P<mac>[0-9a-f:]+) )?"
    r"(?:ether type (?P<ether_type>arp) )?"
    r"(?:ip6? saddr (?P<src>[0-9a-f:./]+) )?"
    r"(?:ip6? daddr (?P<dst>[0-9a-f:./]+) )?"
    r"(?:ct state (?P<state>[a-z]+) )?"
    r"(?:meta nfproto ipv[46] |ether type ip6? )?"
    r"(?:(?:meta l4proto (?P<proto>tcp|udp|icmp|58) )|"
    r"(?:icmpv6 type (?P<icmpv6_type>[0-9]+) )|"
    r"(?:(?P<transport>tcp|udp) dport (?P<dport>[0-9]+) ))?"
    r'counter (?P<action>accept|drop) comment "(?P<id>[a-z0-9_-]+)"'
)


def rebuild(candidate: str, change: str, scope: str = "input") -> str:
    prefix = "add rule " + " ".join(recovery.target(scope)) + " "
    default = "drop" if "policy drop;" in candidate else "accept"
    rows = []
    for line in candidate.splitlines():
        if not line.startswith(prefix):
            continue
        body = line.removeprefix(prefix)
        # O gerador reproduz a regra final. A igualdade integral é verificada abaixo.
        if default == "drop" and body == 'counter drop comment "policy-drop"':
            continue
        match = _DECISION.fullmatch(body)
        if not match:
            continue
        row = {k: v for k, v in match.groupdict().items() if v is not None}
        if "dport" in row:
            row["dport"] = int(row["dport"])
            row["proto"] = row.pop("transport")
        if "icmpv6_type" in row:
            row["icmpv6_type"] = int(row["icmpv6_type"])
            row["proto"] = "icmpv6"
        if row.get("proto") == "58":
            row["proto"] = "icmpv6"
        rows.append(row)
    rules = policy.validate({"version": 1, "scope": scope, "policy": default, "rules": rows})
    script = nft.render(rules, transaction=change, scope=scope, default=default)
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


def _check_pending(folder: Path, scope: str) -> None:
    meta = recovery.read_json(_file(folder, "meta.json"))
    if meta.get("scope", "input") != scope:
        raise ValueError("escopo da pendência divergente")
    boot = meta.get("boot")
    if not isinstance(boot, str) or str(UUID(boot)) != boot:
        raise ValueError("identificação da inicialização anterior inválida")
    if boot == _boot_id():
        raise ValueError("mudança pendente nesta inicialização, use confirm ou rollback")


def _restore_approved(folder: Path, current: str, check: bool, scope: str) -> str:
    script = rebuild(_file(folder, "candidate.nft").read_text(encoding="utf-8"), folder.name, scope)
    expected = _file(folder, "expected.nft").read_text(encoding="utf-8")
    if current and current != expected:
        raise ValueError(f"tabela {' '.join(recovery.target(scope)[:2])} divergente, verifique o console")
    preview = recovery.run("/usr/bin/unshare", "--net", deploy.PYTHON, "-I", "-S",
                           recovery.__file__, "preview", scope, data=script, timeout=30)
    if preview != expected or f'comment "guardiao:{folder.name}"' not in preview:
        raise ValueError("ensaio isolado diverge da política aprovada")
    if current:
        if recovery.snapshot(scope) != expected:
            raise ValueError("tabela alterada durante o ensaio, verifique o console")
        return f"Política {folder.name} já ativa."
    recovery.batch(script, check=True)
    if check:
        return f"Política {folder.name} pronta para restaurar."
    # A primeira instrução é create. Uma colisão tardia faz o lote inteiro falhar.
    recovery.batch(script)
    if recovery.snapshot(scope) != expected:
        raise ValueError("tabela restaurada diverge da política aprovada")
    return f"Política {folder.name} restaurada."


def restore(*, check: bool = False, scope: str = "input") -> str:
    root, _ = deploy._context(scope)
    try:
        with recovery.locked(root) as state:
            pending = state["pending"]
            approved = state["approved"]
            if pending:
                _check_pending(root / pending, scope)
            current = recovery.snapshot(scope)
            if approved:
                result = _restore_approved(root / approved, current, check, scope)
            elif current:
                raise ValueError(f"tabela {' '.join(recovery.target(scope)[:2])} existente sem aprovação local")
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
