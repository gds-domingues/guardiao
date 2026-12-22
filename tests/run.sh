#!/usr/bin/env bash
# Execute na raiz do projeto, após instalar a CLI no ambiente virtual.
set -euo pipefail
.venv/bin/python -m unittest discover -s tests -v
lab=$(mktemp -d)
trap 'rm -f -- "$lab/plan.nft" "$lab/chain.json"; rmdir -- "$lab"' EXIT
.venv/bin/guardiao plan examples/lab.yaml > "$lab/plan.nft"
sudo bash tests/lab.sh "$lab/plan.nft" > "$lab/chain.json"
.venv/bin/guardiao status "$lab/chain.json"
.venv/bin/guardiao compare examples/lab.yaml "$lab/chain.json"
