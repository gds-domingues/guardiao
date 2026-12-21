"""Interface de terminal. Somente os comandos de edição gravam o YAML."""

import argparse
import sys
from pathlib import Path

from . import nft, readings, storage
from .policy import PROTOCOLS


def parser() -> argparse.ArgumentParser:
    cli = argparse.ArgumentParser(prog="guardiao", description="Firewall de laboratório")
    commands = cli.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("status", "ler regras e contadores de nft -j"),
        ("events", "ler bloqueios de journalctl -k -o json"),
    ):
        cmd = commands.add_parser(name, help=help_text)
        cmd.add_argument("file", nargs="?", type=Path, help="arquivo ou entrada padrão se omitido")
    for name, help_text in (
        ("validate", "verificar a política e a ordem das regras"),
        ("list", "listar regras do YAML na ordem de avaliação"),
        ("add", "cadastrar uma regra no fim da lista"),
        ("enable", "habilitar uma regra no YAML"),
        ("disable", "desabilitar uma regra no YAML"),
        ("remove", "remover uma regra do YAML"),
        ("plan", "gerar plano nftables sem executá-lo"),
    ):
        cmd = commands.add_parser(name, help=help_text)
        cmd.add_argument("file", type=Path, metavar="ARQUIVO")
        if name in ("add", "enable", "disable", "remove"):
            cmd.add_argument("id", metavar="ID")
        if name == "add":
            cmd.add_argument("action", choices=("accept", "drop"))
            cmd.add_argument("--src", help="IP ou rede de origem")
            cmd.add_argument("--dst", help="IP ou rede de destino")
            cmd.add_argument("--proto", choices=PROTOCOLS)
            cmd.add_argument("--dport", type=int, help="porta de destino")
            cmd.add_argument("--iif", help="interface de entrada")
            cmd.add_argument("--mac", help="MAC de origem no enlace local")
        if name == "plan":
            cmd.add_argument("--against", type=Path, help="comparar com um YAML anterior")
    return cli


def edit(doc: dict, args: argparse.Namespace) -> None:
    if args.command == "add":
        keys = ("id", "action", "src", "dst", "proto", "dport", "iif", "mac")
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
        if args.command in ("status", "events"):
            if args.file:
                with args.file.open(encoding="utf-8") as stream:
                    readings.show(args.command, stream)
            else:
                readings.show(args.command, sys.stdin)
            return 0
        doc, rules = storage.load(args.file)
        if args.command == "validate":
            print(f"OK — {sum(r.enabled for r in rules)} de {len(rules)} regras habilitadas no YAML.")
        elif args.command == "list":
            print("ESTADO\tID\tAÇÃO\tFILTRO")
            for rule in rules:
                state = "on" if rule.enabled else "off"
                print(f"{state}\t{rule.id}\t{rule.action}\t{nft.match(rule)}")
        elif args.command == "plan":
            if args.against:
                _, before = storage.load(args.against)
                print(nft.changes(before, rules), end="")
            else:
                print(nft.render(rules), end="")
        else:
            edit(doc, args)
            storage.save(args.file, doc)
            print(f"YAML atualizado em {args.file}. Revise com guardiao plan.")
    except (OSError, ValueError) as exc:
        print(f"Erro — {exc}", file=sys.stderr)
        return 2
    return 0
