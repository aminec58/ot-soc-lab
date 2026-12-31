# Installer le SIEM : soc-elastic01

Elasticsearch et Kibana 9.5.8 sur une VM dédiée, sans Internet. Filebeat les alimente depuis la sonde.

**Pourquoi un SIEM neuf.** L'ancien demande 8 Go de mémoire : ce PC ne les a pas. Celui-ci tient dans 2,5 Go et ne s'allume qu'à la demande. Wazuh et TheHive viendront ensuite, pour la même raison.

| Fichier | Rôle |
|---|---|
| `install-elastic.sh` | Installe tout sur `soc-elastic01`, et génère les secrets sur place |
| `mettre-a-jour.sh` | Envoie pipelines, modèles et droits à un SIEM déjà installé. À relancer après chaque changement, avant de toucher à la sonde |
| `elasticsearch.yml`, `elasticsearch.service` | Un nœud, HTTPS, 400 Mo de mémoire Java |
| `kibana.yml`, `kibana.service` | Kibana en français, aucun appel vers Internet |
| `filebeat.yml`, `filebeat-memoire.conf` | Sur la sonde : cinq journaux et le score envoyés, mémoire plafonnée |

## Machine

Ubuntu Server 24.04, 2 processeurs, 2,5 Go de mémoire, 2 Go de swap, 20 Go de disque. Une seule carte, sur VMnet11 : `10.50.20.10/24`, sans passerelle ni DNS. Aucun chemin vers la cellule OT.

## 1. Télécharger, sur Windows

Depuis `https://artifacts.elastic.co/downloads/`, chaque archive **et** son fichier `.sha512` :

- `elasticsearch/elasticsearch-9.5.8-linux-x86_64.tar.gz`
- `kibana/kibana-9.5.8-linux-x86_64.tar.gz`
- `beats/filebeat/filebeat-9.5.8-amd64.deb`

Les copier par `scp`, avec le dossier `siem/` du dépôt.

## 2. Installer, sur soc-elastic01

```bash
sudo siem/elastic/installation/install-elastic.sh ~/archives
```

Le script vérifie les empreintes, puis finit par le lien du tableau de bord. Les secrets restent dans `/root/elastic-secrets`. Supprimer ensuite les archives : elles occupent 1,3 Go.

## 3. Brancher la sonde, sur soc-zeek01

Copier `/opt/elasticsearch/config/certs/http.crt` depuis `soc-elastic01`, puis :

```bash
sha512sum -c filebeat-9.5.8-amd64.deb.sha512 && sudo dpkg -i filebeat-9.5.8-amd64.deb
sudo install -m 600 filebeat.yml /etc/filebeat/filebeat.yml
sudo install -m 644 http.crt /etc/filebeat/http.crt
sudo install -D -m 644 filebeat-memoire.conf /etc/systemd/system/filebeat.service.d/memoire.conf
sudo filebeat keystore create
sudo filebeat keystore add ES_API_KEY        # valeur : fin de /root/elastic-secrets
sudo filebeat test config && sudo filebeat test output
sudo systemctl daemon-reload && sudo systemctl enable --now filebeat
```

## 4. Regarder

`http://10.50.20.10:5601/app/dashboards?auth_provider_hint=lecture#/view/ot-cellule`, depuis Windows. Ce lien ouvre Kibana en lecture seule, sans mot de passe. Pour administrer : compte `elastic`, mot de passe dans `/root/elastic-secrets`.

## Choix à connaître

- **SIEM éteint, rien n'est perdu pendant 30 jours.** Zeek compresse ses journaux chaque heure. Filebeat lit aussi ces archives et reprend où il s'était arrêté. Au-delà du délai (`ignore_older`), il marque l'archive comme lue sans l'envoyer, et allonger le délai après coup n'en récupère qu'une partie ([essai](../../../docs/preuves/2026-12-30-filebeat-delai-rattrapage.txt)). Le premier réglage, 7 jours, était trop court pour un SIEM allumé à la demande ; [30 jours sur la sonde](../../../docs/preuves/2026-12-30-filebeat-30-jours.txt) depuis le 30/12/2026. Ce jour-là, après 5 jours d'arrêt, tout est arrivé : 64 833 échanges, 17 alertes et 8 624 lignes de score, sans écart ([comptes heure par heure](../../../docs/preuves/2026-12-30-rattrapage-kibana.txt)). La lecture des `.gz` est encore une fonction bêta de Filebeat.
- **Archives au début identique.** ICSNPP recopie de vieilles requêtes sans réponse en tête de plusieurs journaux. Une empreinte de 64 octets les confondait : deux heures manquaient dans Kibana à la première installation. Elle va maintenant jusqu'à 64 Ko ([avant et après](../../../docs/preuves/2026-12-25-siem-archives-debut-commun.txt)). Limite : au-delà de 64 Ko identiques, le défaut reviendrait.
- **Pas de doublon.** Chaque ligne a une empreinte. ICSNPP écrit plusieurs fois une requête en attente : elle n'est comptée qu'une fois.
- **Durée de conservation** : 30 jours pour les échanges Modbus et les connexions, un an pour les alertes et le score.
- **Clé de la sonde** : elle peut ajouter des lignes, ni les lire ni les effacer. Une sonde compromise ne peut donc pas nettoyer ses traces dans le SIEM.
- **Kibana en HTTP, lecture sans mot de passe** : acceptable parce que ce réseau n'existe que dans le PC. À ne pas reproduire ailleurs.

Installation réelle dans le lab : [sortie](../../../docs/preuves/2026-12-25-siem-installation.txt). Essai préalable hors du lab : [sortie](../../../docs/preuves/2026-12-25-siem-essai-installation.txt).

[Retour au SIEM](../../README.md)
