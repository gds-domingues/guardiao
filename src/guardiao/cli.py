"""Interface de terminal para políticas, diagnóstico e aplicação com reversão."""

import argparse
import sys
from importlib.metadata import version
from pathlib import Path

from . import boot, comparison, deploy, history, nft, readings, recovery, storage
from .explain import explain
from .policy import PROTOCOLS, STATES


def parser() -> argparse.ArgumentParser:
    cli = argparse.ArgumentParser(prog="guardiao", description="Firewall de laboratório")
    cli.add_argument("--version", action="version", version="Guardião " + version("guardiao-lab"))
    commands = cli.add_subparsers(dest="command", required=True)

    commands.add_parser("collect", help="ler as cadeias e o journal para dashboard --live")
    panel = commands.add_parser("dashboard", help="abrir um painel local de leitura (padrão demonstração)")
    source = panel.add_mutually_exclusive_group()
    source.add_argument("--capture", action="append", metavar="[ESCOPO=]JSON",
                        help="captura nft -j por escopo, repetível (padrão input)")
    source.add_argument("--live", action="store_true", help="ler a saída contínua de collect por um pipe")
    panel.add_argument("--events", type=Path, metavar="JSONL", help="exportação do journal para --capture")
    panel.add_argument("--policy", action="append", metavar="[ESCOPO=]YAML",
                       help="plano de comparação por escopo, repetível (padrão input)")
    panel.add_argument("--port", type=int, default=0, help="porta em 127.0.0.1 (padrão 0, automática)")

    def scoped(name: str, help_text: str):
        cmd = commands.add_parser(name, help=help_text)
        cmd.add_argument("--scope", choices=tuple(recovery.TARGETS), default="input",
                         help="escopo da política (padrão input)")
        return cmd

    scoped("pending", "consultar transações e plano aprovado")
    scoped("history", "listar as transações armazenadas")
    cmd = scoped("restore-boot", "restaurar a última política aprovada na inicialização")
    cmd.add_argument("--check", action="store_true", help="validar sem alterar a rede ou as aprovações")
    cmd = scoped("prune", "simular a limpeza de backups concluídos")
    cmd.add_argument("--keep", type=int, default=10, metavar="N",
                     help="quantidade adicional a preservar, mínimo 1 (padrão 10)")
    cmd.add_argument("--execute", action="store_true", help="excluir os backups elegíveis")
    for name, help_text in (
        ("confirm", "aprovar uma mudança por uma nova conexão SSH"),
        ("rollback", "restaurar a política anterior a uma mudança pendente"),
    ):
        cmd = scoped(name, help_text)
        cmd.add_argument("change", metavar="ID")
    cmd = commands.add_parser("apply", help="aplicar temporariamente e agendar recuperação")
    cmd.add_argument("file", type=Path, metavar="ARQUIVO")
    cmd.add_argument("--admin-ip", required=True, help="IP ou CIDR de origem da administração")
    cmd.add_argument("--ssh-port", required=True, type=int, help="porta SSH no servidor")
    cmd.add_argument("--iif", required=True, help="interface administrativa")
    cmd.add_argument("--timeout", type=int, default=120, help="prazo em segundos (10 a 900, padrão 120)")
    cmd.add_argument("--console-ready", action="store_true", required=True,
                     help="atesto que disponho de um console alternativo para recuperação")
    for name, help_text in (
        ("status", "ler regras e contadores de nft -j"),
        ("events", "ler bloqueios de journalctl -k -o json"),
    ):
        cmd = scoped(name, help_text)
        cmd.add_argument("file", nargs="?", type=Path, help="arquivo ou entrada padrão se omitido")
    for name, help_text in (
        ("validate", "verificar a política e a ordem das regras"),
        ("list", "listar regras do YAML na ordem de avaliação"),
        ("set-policy", "alterar a política padrão no YAML"),
        ("add", "cadastrar uma regra no fim da lista"),
        ("enable", "habilitar uma regra no YAML"),
        ("disable", "desabilitar uma regra no YAML"),
        ("remove", "remover uma regra do YAML"),
        ("plan", "gerar plano nftables sem executá-lo"),
        ("explain", "prever a primeira decisão da cadeia para um pacote"),
        ("compare", "comparar o YAML com a cadeia do seu escopo"),
    ):
        cmd = commands.add_parser(name, help=help_text)
        cmd.add_argument("file", type=Path, metavar="ARQUIVO")
        if name == "set-policy":
            cmd.add_argument("policy", choices=("accept", "drop"))
        if name in ("add", "enable", "disable", "remove"):
            cmd.add_argument("id", metavar="ID")
        if name == "add":
            cmd.add_argument("action", choices=("accept", "drop"))
            cmd.add_argument("--ether-type", choices=("arp",), help="exceção ARP na ponte")
        if name in ("add", "explain"):
            packet = name == "explain"
            kind = "IP" if packet else "IP ou rede"
            cmd.add_argument("--src", required=packet, help=f"{kind} de origem")
            cmd.add_argument("--dst", required=packet, help=f"{kind} de destino")
            cmd.add_argument("--proto", required=packet, choices=PROTOCOLS)
            cmd.add_argument("--state", choices=STATES, help="estado de conexão do conntrack")
            cmd.add_argument("--icmpv6-type", type=int, help="tipo ICMPv6 numérico")
            cmd.add_argument("--dport", type=int, help="porta de destino TCP ou UDP")
            cmd.add_argument("--iif", help="interface de entrada")
            cmd.add_argument("--oif", help="interface de saída no encaminhamento")
            cmd.add_argument("--mac", help="MAC de origem no enlace local")
        if name == "plan":
            cmd.add_argument("--against", type=Path, help="comparar com um YAML anterior")
        if name == "compare":
            source = cmd.add_mutually_exclusive_group()
            source.add_argument("snapshot", nargs="?", type=Path, metavar="JSON",
                                help="arquivo de nft -j ou entrada padrão se omitido")
            source.add_argument("--live", action="store_true", help="consultar o nft local em modo de leitura")
    return cli


def edit(doc: dict, args: argparse.Namespace) -> None:
    if args.command == "set-policy":
        doc["policy"] = args.policy
        return
    if args.command == "add":
        keys = ("id", "action", "src", "dst", "proto", "dport", "iif", "oif", "mac",
                "state", "icmpv6_type", "ether_type")
        doc["rules"].append({k: vars(args)[k] for k in keys if vars(args)[k] is not None})
        return
    for rule in doc["rules"]:
        if rule["id"] == args.id:
            if args.command == "remove":
                doc["rules"].remove(rule)
            else:
                rule["enabled"] = args.command == "enable"
            return
    raise ValueError(f"regra inexistente ({args.id})")


def main(argv=None) -> int:
    cli = parser()
    args = cli.parse_args(argv)
    try:
        if args.command in ("dashboard", "collect"):
            from . import dashboard
            return dashboard.run(args)
        if args.command == "restore-boot":
            print(boot.restore(check=args.check, scope=args.scope))
            return 0
        if args.command == "history":
            print(history.show(args.scope))
            return 0
        if args.command == "prune":
            print(history.prune(keep=args.keep, execute=args.execute, scope=args.scope))
            return 0
        if args.command == "pending":
            print(deploy.status(args.scope))
            return 0
        if args.command in ("confirm", "rollback"):
            deploy.finish(args.change, confirm=args.command == "confirm", scope=args.scope)
            result = "aprovada" if args.command == "confirm" else "revertida"
            print(f"Transação {args.change} {result}.")
            return 0
        if args.command in ("status", "events"):
            if args.file:
                with args.file.open(encoding="utf-8") as stream:
                    readings.show(args.command, stream, scope=args.scope)
            else:
                readings.show(args.command, sys.stdin, scope=args.scope)
            return 0
        doc, rules = storage.load(args.file)
        scope = doc.get("scope", "input")
        default = doc.get("policy", "accept")
        name = " ".join(recovery.target(scope))
        if args.command == "apply":
            change = deploy.apply(rules, admin_ip=args.admin_ip, ssh_port=args.ssh_port,
                                  iif=args.iif, timeout=args.timeout, console_ready=args.console_ready,
                                  scope=scope, default=default)
            print(change)
            option = "" if scope == "input" else f" --scope {scope}"
            print(f"Abra outra conexão SSH e execute guardiao confirm {change}{option} "
                  f"antes da reversão em {args.timeout} s.", file=sys.stderr)
        elif args.command == "explain":
            print(explain(rules, src=args.src, dst=args.dst, proto=args.proto,
                          dport=args.dport, iif=args.iif, oif=args.oif, mac=args.mac, scope=scope,
                          state=args.state, icmpv6_type=args.icmpv6_type, default=default))
        elif args.command == "compare":
            if args.live:
                data = comparison.read_live(scope)
            elif args.snapshot:
                data = args.snapshot.read_text(encoding="utf-8-sig")
            elif sys.stdin.isatty():
                raise ValueError("forneça um arquivo JSON, use um pipe ou informe --live")
            else:
                data = sys.stdin.read()
            diff = comparison.compare(rules, data, scope=scope, default=default)
            if diff:
                print(diff)
                return 1
            print(f"A cadeia {name} corresponde ao plano.")
        elif args.command == "validate":
            print(f"OK — {sum(r.enabled for r in rules)} de {len(rules)} regras habilitadas no YAML. "
                  f"Cadeia {name}. Política padrão {default}.")
        elif args.command == "list":
            print(f"Cadeia — {name}. Política padrão {default}.")
            print("ESTADO\tID\tAÇÃO\tFILTRO")
            for rule in rules:
                state = "on" if rule.enabled else "off"
                print(f"{state}\t{rule.id}\t{rule.action}\t{nft.match(rule, scope=scope)}")
        elif args.command == "plan":
            if args.against:
                old_doc, before = storage.load(args.against)
                if old_doc.get("scope", "input") != scope:
                    raise ValueError("compare planos do mesmo escopo")
                print(nft.changes(before, rules, scope=scope, old_default=old_doc.get("policy", "accept"),
                                  default=default), end="")
            else:
                print(nft.render(rules, scope=scope, default=default), end="")
        else:
            edit(doc, args)
            storage.save(args.file, doc)
            print(f"YAML atualizado em {args.file}. Revise com guardiao plan.")
    except (OSError, ValueError) as exc:
        print(f"Erro — {exc}", file=sys.stderr)
        return 2
    return 0
