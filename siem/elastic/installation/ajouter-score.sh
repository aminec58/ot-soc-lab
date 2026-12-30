#!/usr/bin/env bash
# Prepare Elasticsearch a recevoir le score de la sonde (ml/score_stream.py).
# A lancer en root sur soc-elastic01 ; install-elastic.sh le fait deja sur une VM neuve.
# La cle de Filebeat garde sa valeur : elle gagne un droit d'ajout, rien d'autre.
set -euo pipefail

ici=$(cd "$(dirname "$0")" && pwd)
api() {  # methode, chemin, corps
  curl -sS --fail-with-body --cacert /opt/elasticsearch/config/certs/http.crt \
    -K /root/elastic-secrets -H 'Content-Type: application/json' \
    -X "$1" "https://127.0.0.1:9200$2" ${3:+-d "$3"} && echo
}

api PUT /_ingest/pipeline/ot-score "@$ici/../pipeline-ot-score.json"
api PUT /_index_template/ot-score "@$ici/../modele-ot-score.json"
api PUT /_security/role/ot_lecture '{
  "indices": [{"names": ["logs-ot.modbus-*", "logs-ot.score-*", "logs-zeek.notice-*"],
               "privileges": ["read", "view_index_metadata"]}],
  "applications": [{"application": "kibana-.kibana", "resources": ["space:default"],
                    "privileges": ["feature_dashboard_v2.read", "feature_discover_v2.read"]}]}'

cle=$(api GET '/_security/api_key?name=filebeat-soc-zeek01&active_only=true&filter_path=api_keys.id' '' |
  grep -oE '"id":"[^"]+"' | cut -d'"' -f4)
[ "$(wc -w <<<"$cle")" = 1 ] || { echo "une seule cle filebeat-soc-zeek01 attendue" >&2; exit 1; }
api PUT "/_security/api_key/$cle" '{"role_descriptors": {"envoi": {
  "cluster": ["monitor"],
  "indices": [{"names": ["logs-ot.modbus-default", "logs-ot.score-default", "logs-zeek.notice-default"],
               "privileges": ["create_doc", "auto_configure"]}]}}}'
