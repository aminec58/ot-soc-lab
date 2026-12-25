#!/usr/bin/env bash
# Refait les chiffres de docs/ia-evaluation.md : apprentissage, puis comparaison.
#
#   ml/evaluer.sh <normal.csv> <dossier de l'essai> [options de entrainer.py]
#
# normal.csv vient de fenetres.py. Le dossier de l'essai contient modbus_detailed.log,
# essai.jsonl (journal de tests/scenarios/run.py) et notice.log.
set -euo pipefail

[ $# -ge 2 ] || { echo "usage : $0 <normal.csv> <dossier de l'essai> [options]" >&2; exit 2; }
normal=$1 essai=$2
shift 2
ici=$(dirname "$0")
modele=$(mktemp -d)
trap 'rm -rf "$modele"' EXIT

python3 "$ici/entrainer.py" "$normal" "$@" -o "$modele/modele.joblib"
echo
python3 "$ici/evaluer.py" "$modele/modele.joblib" \
  "$essai/modbus_detailed.log" "$essai/essai.jsonl" "$essai/notice.log"
