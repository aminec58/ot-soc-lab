#!/usr/bin/env bash
# Rejoue une capture dans Zeek et resume ce que voient les regles du lab.
#
#   scripts/replay.sh [-g] <capture.pcap>
#
#   -g   garde les journaux produits et affiche leur dossier
#
# Le rejeu ecrit dans un dossier temporaire, jamais dans les journaux de la sonde.
# Il charge local.zeek (la configuration en service) puis les regles. Variables :
#   ZEEK    executable a utiliser (sinon zeek, puis /opt/zeek/bin/zeek)
#   REGLES  script de regles (vide : local.zeek les charge deja)
#
# Code retour : 0 aucune notice des regles OT, 1 au moins une, 2 rejeu impossible.
set -euo pipefail

erreur() { echo "erreur : $*" >&2; exit 2; }

garder=non
if [ "${1:-}" = "-g" ]; then garder=oui; shift; fi
[ $# -eq 1 ] || erreur "usage : $0 [-g] <capture.pcap>"
[ -r "$1" ] || erreur "capture illisible : $1"

capture=$(realpath -- "$1")
depot=$(cd "$(dirname "$0")/.." && pwd)
regles=${REGLES-$depot/zeek/ot-modbus-lab.zeek}
zeek=${ZEEK:-$(command -v zeek || echo /opt/zeek/bin/zeek)}
command -v "$zeek" >/dev/null || erreur "Zeek introuvable"
command -v jq >/dev/null || erreur "jq introuvable"

dossier=$(mktemp -d)
if [ "$garder" = non ]; then trap 'rm -rf "$dossier"' EXIT; fi
cd "$dossier"

"$zeek" -C -r "$capture" local ${regles:+"$regles"} policy/tuning/json-logs \
  policy/protocols/modbus/known-masters-slaves >sortie.txt 2>&1 ||
  { cat sortie.txt >&2; erreur "Zeek a echoue"; }

[ -s modbus.log ] || erreur "aucun echange Modbus dans la capture"

compter() { sort | uniq -c | sort -k1,1nr -k2; }

echo "Capture   : $(basename "$capture")"
echo "SHA-256   : $(sha256sum "$capture" | cut -d' ' -f1)"
echo "Zeek      : $("$zeek" --version | awk '{print $NF}')"
jq -rs '"Periode   : \(.[0].ts|floor|todate) a \(.[-1].ts|floor|todate)"' modbus.log

echo; echo "Codes fonction (modbus.log)"
jq -r '[.pdu_type, .func] | join(" ")' modbus.log | compter

echo; echo "Exceptions (modbus.log)"
jq -r '.exception // empty' modbus.log | compter
echo "  total : $(jq -r '.exception // empty' modbus.log | wc -l)"

echo; echo "Signatures : unit, fonction, adresse, quantite (modbus_detailed.log)"
if [ -s modbus_detailed.log ]; then
  # ICSNPP repete les requetes en attente a chaque fin de connexion : une ligne par requete.
  jq -r '[.uid, .tid // "-", .ts, .unit, .func, .address // "-", .quantity // "-"] | join(" ")' \
    modbus_detailed.log | sort -u | cut -d' ' -f4- | compter
else
  echo "  non disponible : ICSNPP-Modbus n'est pas charge"
fi

echo; echo "Intervalle entre deux lectures FC1, par maitre"
jq -r 'select(.func == "READ_COILS" and .pdu_type == "REQ") | [."id.orig_h", .ts] | @tsv' \
  modbus.log | awk '
    ($1 in t) { d = $2 - t[$1]; n[$1]++; s[$1] += d; q[$1] += d * d; if (d > m[$1]) m[$1] = d }
    { t[$1] = $2 }
    END { for (h in n) { a = s[h] / n[h]; v = q[h] / n[h] - a * a; if (v < 0) v = 0
      printf "  %s : moyenne %.4f s, ecart-type %.2f ms, maximum %.3f s\n", h, a, 1000 * sqrt(v), m[h] } }'

echo; echo "Anomalies de protocole (weird.log)"
if [ -s weird.log ]; then jq -r .name weird.log | compter; else echo "  aucune"; fi

notices() {  # selecteur jq
  if [ -s notice.log ]; then jq -r ".note | select($1)" notice.log; fi
}
ot=$(notices 'startswith("OTModbus::")' | compter)
autres=$(notices 'startswith("OTModbus::") | not' | compter)
echo; echo "Notices des regles OT (notice.log)"
echo "${ot:-  aucune}"
echo; echo "Autres notices de Zeek, sans effet sur le code retour"
echo "${autres:-  aucune}"

if [ "$garder" = oui ]; then echo; echo "Journaux : $dossier"; fi
if [ -n "$ot" ]; then exit 1; fi
