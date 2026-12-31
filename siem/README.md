# SIEM : Wazuh et Elastic

Ce qu'il faut pour amener les journaux de la sonde dans le SIEM. **Elastic est en service** depuis le 25/12/2026, sur une VM allumée à la demande : [procédure](elastic/installation/README.md), [installation réelle](../docs/preuves/2026-12-25-siem-installation.txt). **Wazuh n'est pas déployé** : le PC n'a pas la mémoire pour les deux, ses règles n'ont tourné qu'en conteneur.

| Fichier | Où il va | Version |
|---|---|---|
| [wazuh/agent-sonde.conf](wazuh/agent-sonde.conf) | `ossec.conf` de l'agent, sur la sonde | Wazuh 4.14.1 |
| [wazuh/wazuh-agent-sonde.conf](wazuh/wazuh-agent-sonde.conf) | Complément systemd de l'agent, sur la sonde | Création du fichier vide seulement, pas le service |
| [wazuh/local_rules_ot.xml](wazuh/local_rules_ot.xml) | `etc/rules/` du manager | `wazuh-logtest` 4.14.1 |
| [elastic/pipeline-ot-modbus.json](elastic/pipeline-ot-modbus.json) | Ingest pipeline `ot-modbus` | Elasticsearch 9.5.8 |
| [elastic/modele-ot-modbus.json](elastic/modele-ot-modbus.json) | Index template `ot-modbus` | Elasticsearch 9.5.8 |
| [elastic/pipeline-zeek-notice.json](elastic/pipeline-zeek-notice.json), [elastic/modele-zeek-notice.json](elastic/modele-zeek-notice.json) | Les mêmes, pour les alertes `notice.log` | Elasticsearch 9.5.8 |
| [elastic/pipeline-zeek-reseau.json](elastic/pipeline-zeek-reseau.json), [elastic/modele-zeek-reseau.json](elastic/modele-zeek-reseau.json) | Les mêmes, pour `conn.log`, `ssl.log` et `known_modbus.log` | Elasticsearch 9.5.8 |
| [elastic/pipeline-ot-score.json](elastic/pipeline-ot-score.json), [elastic/modele-ot-score.json](elastic/modele-ot-score.json) | Les mêmes, pour le [score en continu](../ml/README.md#en-continu-sur-la-sonde) | Elasticsearch 9.5.8 |
| [elastic/tableau-de-bord-ot.ndjson](elastic/tableau-de-bord-ot.ndjson) | Kibana, « Saved objects », « Import » | Kibana 9.5.8 |

L'agent Wazuh s'installe sur la sonde, **jamais sur l'automate** : il faudrait une route de la cellule OT vers le SOC.

## Wazuh : la première alerte se perd

`notice.log` n'existe pas tant qu'aucune règle ne s'est déclenchée. Sur un réseau OT calme, c'est le cas normal. Or, si le fichier est absent au démarrage de l'agent, Wazuh l'ouvre ensuite **par la fin** : la première alerte est perdue, celle qui compte le plus. `only-future-events` à `no` n'y change rien.

Le complément systemd crée le fichier vide avant le démarrage de l'agent. Mesures avec et sans, rotation comprise : [sorties](../docs/preuves/2026-12-23-wazuh-lecture-notice-log.txt).

Après une disparition ou une rotation du fichier, rien n'est perdu, mais l'agent ne revérifie que toutes les 64 s : une alerte peut arriver avec ce retard.

## Elastic : les journaux d'ICSNPP

L'[intégration Zeek](https://www.elastic.co/docs/reference/integrations/zeek) d'Elastic ne connaît pas les `modbus_*.log` d'ICSNPP, et son agent demande plus de mémoire. Filebeat envoie donc directement les journaux : `modbus_detailed.log`, `notice.log`, `conn.log`, `ssl.log` et `known_modbus.log`.

- `@timestamp` est l'heure de Zeek, pas celle de l'ingestion.
- Adresses, quantités et valeurs sont des entiers : on peut chercher « valeur écrite supérieure à 1000 ».
- Les registres lus par l'IHM ont un nom : `ot.station.niveau`, `ot.station.sp_bas`, etc.
- Une ligne illisible n'est pas perdue : elle garde son texte dans `event.original` et porte `event.kind: pipeline_error`.

Essai sur 2 031 lignes : [sorties](../docs/preuves/2026-12-23-elastic-pipeline-ot-modbus.txt).

### Les connexions sans échange

Un balayage TCP ou une saturation des sessions (D12) n'envoie aucune requête Modbus : seul `conn.log` les montre. Dans Kibana, « Discover », mode ES|QL :

```text
FROM logs-zeek.conn-default
| WHERE destination.ip == "10.50.10.10" AND destination.port == 502
    AND (zeek.conn.orig_bytes == 0 OR zeek.conn.conn_state == "RSTO")
    AND zeek.conn.conn_state NOT IN ("REJ", "S0")
| STATS connexions = COUNT(*), debut = MIN(@timestamp), fin = MAX(@timestamp)
    BY source.ip, zeek.conn.conn_state
```

![Discover, le 25/12 de 9 h 40 à 10 h 05 : 15 sessions vides et 6 connexions coupées, toutes de 10.50.10.66](../docs/images/kibana-connexions-d12.png)

*Les 21 connexions de l'essai du 25/12, dans le Kibana du lab. Capture faite avant l'ajout du filtre `REJ` et `S0`, essayé seulement hors du lab.*

**Pourquoi écarter `REJ` et `S0`.** Ce sont les tentatives refusées ou sans réponse. Quand l'automate est éteint, l'IHM continue d'essayer : 1 128 refus en 8 jours cachaient l'essai. Contrepartie : un balayage lancé pendant que l'automate est éteint n'apparaît pas ici.

En service sur le lab depuis le 31/12/2026 : 6 799 connexions, 567 sessions TLS et 29 machines Modbus relevées depuis le 23/12, sans écart avec la sonde ([comptes](../docs/preuves/2026-12-31-connexions-kibana.txt), [essai préalable](../docs/preuves/2026-12-31-siem-connexions.txt)). `conn.log` contient aussi le trafic de Windows, dont son adresse IPv6 locale : la masquer avant de publier une capture.

## Kibana : la cellule en 10 secondes

Chaque indicateur affiche sa valeur attendue. Vert : conforme. Rouge : à expliquer. Captures prises sur le lab le 25/12/2026.

![Tableau de bord du lab de 12 h à 14 h : quatre indicateurs verts, 126 requêtes par minute, niveau de cuve entre 300 et 800](../docs/images/kibana-trafic-normal.png)

*Deux heures de trafic normal : un seul maître, aucune écriture, aucune alerte.*

![Tableau de bord du lab de 10 h 20 à 10 h 50 : deux maîtres, une écriture, deux alertes venant de 10.50.10.66](../docs/images/kibana-alerte.png)

*Une seule écriture envoyée par `ot-test01` à 10 h 34. Zeek l'a signalée en direct ; Kibana, installé l'après-midi, l'a reprise dans les journaux.*

**Une alerte arrive dans Kibana en 2 à 3 secondes.** Mesuré sur une vraie panne : le PC sort de veille à 15 h 22, l'automate ne répond plus, Zeek signale le silence et Kibana reçoit l'alerte 2,3 s plus tard.

![Quatre alertes dans Kibana, avec l'heure de Zeek, l'heure d'arrivée et le délai](../docs/images/kibana-delai-alertes.jpg)

*Les 430 s de la deuxième ligne sont la veille du PC : tout le lab dormait.*

Les échanges Modbus suivent le même rythme : 2,5 s en médiane, 9,6 s au plus, sur 1 512 échanges en 12 minutes ([capture](../docs/images/kibana-delai-echanges.jpg)).

| Panneau | Question | Un écart veut dire |
|---|---|---|
| Maîtres actifs | Qui parle à l'automate ? | 2 : un intrus. 0 : l'IHM ou la sonde est arrêtée |
| Écritures, exceptions, alertes | S'est-il passé quelque chose ? | Tout chiffre au-dessus de 0 |
| Requêtes par fonction | Que demande-t-on ? | Une couleur de plus : une fonction jamais utilisée ici |
| Lectures FC1 par minute | L'IHM garde-t-elle son rythme ? | Creux : IHM en panne. Pic : second logiciel |
| Niveau et consignes | Que fait la cuve ? | Une ligne de consigne qui bouge : quelqu'un l'a changée |
| Règles déclenchées | Par où commencer ? | La règle, sa source et le nombre d'alertes |

**Rien ne se perd entre la sonde et Kibana.** 252 346 échanges dans les journaux de la sonde, 252 346 dans Elasticsearch, heure par heure, y compris après une coupure du SIEM de 11 minutes : [comptes](../docs/preuves/2026-12-25-siem-donnees.txt).

## Reste à faire

Retrouver dans Kibana les autres écarts, en direct. Puis Wazuh et TheHive.

[Retour à la documentation](../docs/README.md)
