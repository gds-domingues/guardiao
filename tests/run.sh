#!/usr/bin/env bash
# Execute na raiz do projeto, após instalar a CLI no ambiente virtual.
set -euo pipefail
.venv/bin/python -m unittest discover -s tests -v
plan=$(mktemp)
trap 'rm -f -- "$plan"' EXIT
.venv/bin/guardiao plan examples/lab.yaml > "$plan"
sudo bash tests/lab.sh "$plan" | .venv/bin/guardiao status
