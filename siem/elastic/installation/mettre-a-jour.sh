#!/usr/bin/env bash
# Envoie dans Elasticsearch les pipelines, les modeles et les droits de ce dossier.
# A lancer en root sur soc-elastic01, apres chaque changement ; install-elastic.sh le fait deja.
# La cle de Filebeat garde sa valeur : elle peut ajouter des lignes, rien d'autre.
set -euo pipefail

ici=$(cd "$(dirname "$0")" && pwd)
api() {  # methode, chemin, corps
  curl -sS --fail-with-body --cacert /opt/elasticsearch/config/certs/http.crt \
    -K /root/elastic-secrets -H 'Content-Type: application/json' \
    -X "$1" "https://127.0.0.1:9200$2" ${3:+-d "$3"} && echo
}

# Juste apres un demarrage, Elasticsearch repond 503 tant que ses index sont fermes.
for _ in $(seq 60); do
  api GET '/_cluster/health?filter_path=status' '' 2>/dev/null | grep -qE 'green|yellow' && break
  sleep 2
done

for n in ot-modbus ot-score zeek-notice zeek-reseau; do
  api PUT "/_ingest/pipeline/$n" "@$ici/../pipeline-$n.json"
  api PUT "/_index_template/$n" "@$ici/../modele-$n.json"
done

api PUT /_security/role/ot_lecture '{
  "indices": [{"names": ["logs-ot.*", "logs-zeek.*"], "privileges": ["read", "view_index_metadata"]}],
  "applications": [{"application": "kibana-.kibana", "resources": ["space:default"],
                    "privileges": ["feature_dashboard_v2.read", "feature_discover_v2.read"]}]}'

cle=$(api GET '/_security/api_key?name=filebeat-soc-zeek01&active_only=true&filter_path=api_keys.id' '' |
  grep -oE '"id":"[^"]+"' | cut -d'"' -f4)
[ "$(wc -w <<<"$cle")" = 1 ] || { echo "une seule cle filebeat-soc-zeek01 attendue" >&2; exit 1; }
api PUT "/_security/api_key/$cle" '{"role_descriptors": {"envoi": {
  "cluster": ["monitor"],
  "indices": [{"names": ["logs-ot.modbus-default", "logs-ot.score-default", "logs-zeek.notice-default",
                         "logs-zeek.conn-default", "logs-zeek.ssl-default", "logs-zeek.known_modbus-default"],
               "privileges": ["create_doc", "auto_configure"]}]}}}'
