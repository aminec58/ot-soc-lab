#!/usr/bin/env bash
# Installe Elasticsearch et Kibana sur soc-elastic01, sans Internet. A lancer en root.
#
#   install-elastic.sh <dossier des archives>
#
# Le dossier contient elasticsearch-<V>-linux-x86_64.tar.gz, kibana-<V>-linux-x86_64.tar.gz
# et leurs fichiers .sha512, telecharges depuis artifacts.elastic.co.
# Les secrets sont generes sur la VM et restent dans /root/elastic-secrets (droits 600).
set -euo pipefail

V=9.5.8
IP=10.50.20.10
[ $# -eq 1 ] || { echo "usage : $0 <dossier des archives>" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "a lancer en root" >&2; exit 2; }
archives=$(realpath -- "$1")
ici=$(cd "$(dirname "$0")" && pwd)
[ ! -e /opt/elasticsearch ] || { echo "deja installe : /opt/elasticsearch existe" >&2; exit 2; }
ip -br addr | grep -qF "$IP/" || { echo "cette machine n'a pas l'adresse $IP" >&2; exit 2; }
umask 077
hasard() { openssl rand -hex 24; }

echo "1. Archives"
(cd "$archives" && sha512sum -c "elasticsearch-$V-linux-x86_64.tar.gz.sha512" \
  "kibana-$V-linux-x86_64.tar.gz.sha512")
for p in elasticsearch kibana; do
  id "$p" >/dev/null 2>&1 || useradd --system --home-dir "/opt/$p" --shell /usr/sbin/nologin "$p"
  mkdir "/opt/$p"
  tar -xzf "$archives/$p-$V-linux-x86_64.tar.gz" -C "/opt/$p" --strip-components=1 --no-same-owner
  install -d -o "$p" -g "$p" -m 750 "/var/lib/$p" "/var/log/$p"
  chmod 755 "/opt/$p"
done

echo "2. Elasticsearch"
es=/opt/elasticsearch
echo vm.max_map_count=1048576 >/etc/sysctl.d/90-elasticsearch.conf
sysctl -q -p /etc/sysctl.d/90-elasticsearch.conf
mkdir -p $es/config/certs
openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj /CN=soc-elastic01 \
  -addext "subjectAltName=DNS:soc-elastic01,IP:$IP,IP:127.0.0.1" \
  -keyout $es/config/certs/http.key -out $es/config/certs/http.crt 2>/dev/null
install -m 600 "$ici/elasticsearch.yml" $es/config/elasticsearch.yml
$es/bin/elasticsearch-keystore create >/dev/null
admin=$(hasard)
$es/bin/elasticsearch-keystore add -x -f bootstrap.password <<<"$admin"
jeton=$($es/bin/elasticsearch-service-tokens create elastic/kibana lab | awk '{print $NF}')
chown -R elasticsearch:elasticsearch $es
install -m 644 "$ici/elasticsearch.service" "$ici/kibana.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now elasticsearch

printf 'user = "elastic:%s"\n' "$admin" >/root/elastic-secrets
api() {  # methode, chemin, corps
  curl -sS --fail-with-body --cacert $es/config/certs/http.crt -K /root/elastic-secrets \
    -H 'Content-Type: application/json' -X "$1" "https://127.0.0.1:9200$2" ${3:+-d "$3"} && echo
}

for _ in $(seq 90); do
  api GET / '' >/dev/null 2>&1 && break
  sleep 2
done
api GET '/_cluster/health?filter_path=status' ''

echo "3. Pipelines et modeles"
for n in ot-modbus zeek-notice; do
  api PUT "/_ingest/pipeline/$n" "@$ici/../pipeline-$n.json"
  api PUT "/_index_template/$n" "@$ici/../modele-$n.json"
done

echo "4. Droits"
lecteur=$(hasard)
api PUT /_security/role/ot_lecture '{
  "indices": [{"names": ["logs-ot.modbus-*", "logs-zeek.notice-*"], "privileges": ["read", "view_index_metadata"]}],
  "applications": [{"application": "kibana-.kibana", "privileges": ["feature_dashboard_v2.read", "feature_discover_v2.read"], "resources": ["space:default"]}]}'
api PUT /_security/user/lecture "{\"password\": \"$lecteur\", \"roles\": [\"ot_lecture\"]}"
cle=$(api POST /_security/api_key '{"name": "filebeat-soc-zeek01", "role_descriptors": {"envoi": {
  "cluster": ["monitor"],
  "indices": [{"names": ["logs-ot.modbus-default", "logs-zeek.notice-default"], "privileges": ["create_doc", "auto_configure"]}]}}}')
printf '# Filebeat, ES_API_KEY :\n# %s\n' "$(sed -E 's/.*"id":"([^"]+)".*"api_key":"([^"]+)".*/\1:\2/' <<<"$cle")" \
  >>/root/elastic-secrets

echo "5. Kibana"
kb=/opt/kibana
install -m 600 "$ici/kibana.yml" $kb/config/kibana.yml
cp $es/config/certs/http.crt $kb/config/http.crt
chown -R kibana:kibana $kb
en_kibana() { (cd $kb && runuser -u kibana -- "$@"); }
en_kibana bin/kibana-keystore create --silent
ajouter() { en_kibana bin/kibana-keystore add --stdin "$1" >/dev/null; }
ajouter elasticsearch.serviceAccountToken <<<"$jeton"
ajouter xpack.security.authc.providers.anonymous.lecture.credentials.password <<<"$lecteur"
for c in security encryptedSavedObjects reporting; do hasard | ajouter "xpack.$c.encryptionKey"; done
systemctl enable --now kibana
for _ in $(seq 90); do
  curl -s "http://$IP:5601/api/status" | grep -q '"available"' && break
  sleep 2
done

echo "6. Tableau de bord"
importer() {
  curl -sS --fail-with-body -K /root/elastic-secrets -H 'kbn-xsrf: 1' \
    "http://$IP:5601/api/saved_objects/_import?overwrite=true" \
    --form "file=@$ici/../tableau-de-bord-ot.ndjson" && echo
}
# Kibana se dit pret avant d'avoir lu sa licence : l'import repond alors 503.
essai=1
until importer; do
  [ "$essai" -lt 12 ] || { echo "import du tableau de bord impossible" >&2; exit 1; }
  essai=$((essai + 1))
  sleep 5
done
echo "7. Score de la sonde"
"$ici/ajouter-score.sh"
echo "Pret : http://$IP:5601/app/dashboards?auth_provider_hint=lecture#/view/ot-cellule"
