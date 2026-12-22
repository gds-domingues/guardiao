#!/usr/bin/env bash
# Testa uma troca de política com uma conexão TCP em andamento.
set -euo pipefail
if [[ $EUID != 0 || $# != 1 || ! $1 =~ ^(input|routed|bridge)$ ]]; then
    echo "Uso: sudo bash tests/stateful.sh input|routed|bridge" >&2
    exit 2
fi
scope=$1
source tests/net-lab.sh
device "$PWD/.venv/bin/python" -I tests/stateful_traffic.py "$scope" "$left" "$edge" "$right" "$b4" "$b6"
