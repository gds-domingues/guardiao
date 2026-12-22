"""Criar dados da v0.3 para uma VM descartável. Não escreve no estado do host."""

import argparse
import os
import re
import time
from pathlib import Path

from guardiao import deploy, recovery, storage


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("kind", choices=("approved", "pending"))
    args = parser.parse_args()
    root = args.folder
    if (os.geteuid() != 0 or not re.fullmatch(r"/var/tmp/guardiao-vm\.[a-zA-Z0-9]{8}", str(root))
            or root.is_symlink() or not root.is_dir() or root.stat().st_uid != 0
            or root.stat().st_mode & 0o077):
        parser.error("use uma pasta exclusiva criada por root com mktemp -d /var/tmp/guardiao-vm.XXXXXXXX")
    filename = "lab.yaml" if args.kind == "approved" else "base.yaml"
    _, rules = storage.load(Path(__file__).resolve().parents[1] / "examples" / filename)
    with recovery.locked(root) as state:
        if state[args.kind] or state["pending"]:
            parser.error("fixture já inicializada")
        peer = dict(src="192.0.2.10", dst="192.0.2.1", sport=50000, dport=2222,
                    iif="lan0", admin_ip="192.0.2.10")
        folder, _ = deploy._prepare(root, state, rules, peer)
        meta = recovery.read_json(folder / "meta.json")
        meta.update(deadline=time.monotonic() + 120, loaded_ticks=1)
        recovery.save(folder / "meta.json", meta)
        recovery.audit(folder, "applied", "fixture da VM")
        if args.kind == "approved":
            recovery.audit(folder, "confirmed", "fixture da VM")
        recovery.save(root / "state.json", state | {args.kind: folder.name})
        print(folder.name)


if __name__ == "__main__":
    main()
