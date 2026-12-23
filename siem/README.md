# SIEM : Wazuh et Elastic

Ce qu'il faut pour amener les journaux de la sonde dans le SIEM. **Rien n'est encore déployé** : tout a été essayé dans des conteneurs, hors du lab.

| Fichier | Où il va | Essayé avec |
|---|---|---|
| [wazuh/agent-sonde.conf](wazuh/agent-sonde.conf) | `ossec.conf` de l'agent, sur la sonde | Wazuh 4.14.1 |
| [wazuh/wazuh-agent-sonde.conf](wazuh/wazuh-agent-sonde.conf) | Complément systemd de l'agent, sur la sonde | Création du fichier vide seulement, pas le service |
| [wazuh/local_rules_ot.xml](wazuh/local_rules_ot.xml) | `etc/rules/` du manager | `wazuh-logtest` 4.14.1 |
| [elastic/pipeline-ot-modbus.json](elastic/pipeline-ot-modbus.json) | Ingest pipeline `ot-modbus` | Elasticsearch 9.2.0 |
| [elastic/modele-ot-modbus.json](elastic/modele-ot-modbus.json) | Index template `ot-modbus` | Elasticsearch 9.2.0 |
| [elastic/tableau-de-bord-ot.ndjson](elastic/tableau-de-bord-ot.ndjson) | Kibana, « Saved objects », « Import » | Kibana 9.2.0 |

L'agent Wazuh s'installe sur la sonde, **jamais sur l'automate** : il faudrait une route de la cellule OT vers le SOC.

## Wazuh : la première alerte se perd

`notice.log` n'existe pas tant qu'aucune règle ne s'est déclenchée. Sur un réseau OT calme, c'est le cas normal. Or, si le fichier est absent au démarrage de l'agent, Wazuh l'ouvre ensuite **par la fin** : la première alerte est perdue, celle qui compte le plus. `only-future-events` à `no` n'y change rien.

Le complément systemd crée le fichier vide avant le démarrage de l'agent. Mesures avec et sans, rotation comprise : [sorties](../docs/preuves/2026-12-23-wazuh-lecture-notice-log.txt).

Après une disparition ou une rotation du fichier, rien n'est perdu, mais l'agent ne revérifie que toutes les 64 s : une alerte peut arriver avec ce retard.

## Elastic : les journaux d'ICSNPP

La liste des journaux de l'[intégration Zeek](https://www.elastic.co/docs/reference/integrations/zeek) contient `modbus`, `connection`, `notice` et `ssl`, mais ni `known_modbus`, ni les `modbus_*.log` d'ICSNPP. Ces derniers passent par une source de journaux personnalisée, dataset `ot.modbus`. Ne pas y envoyer `modbus.log`, déjà pris par l'intégration Zeek.

```bash
curl -X PUT "$ES/_ingest/pipeline/ot-modbus" -H 'Content-Type: application/json' -d @siem/elastic/pipeline-ot-modbus.json
curl -X PUT "$ES/_index_template/ot-modbus"  -H 'Content-Type: application/json' -d @siem/elastic/modele-ot-modbus.json
```

- `@timestamp` est l'heure de Zeek, pas celle de l'ingestion.
- Adresses, quantités et valeurs sont des entiers : on peut chercher « valeur écrite supérieure à 1000 ».
- Les registres lus par l'IHM ont un nom : `ot.station.niveau`, `ot.station.sp_bas`, etc.
- Une ligne illisible n'est pas perdue : elle garde son texte dans `event.original` et porte `event.kind: pipeline_error`.

Essai sur 2 031 lignes : [sorties](../docs/preuves/2026-12-23-elastic-pipeline-ot-modbus.txt).

## Kibana : la cellule en 10 secondes

Chaque indicateur affiche sa valeur attendue. Vert : conforme. Rouge : à expliquer.

![Tableau de bord sur un trafic normal : quatre indicateurs verts, 126 requêtes par minute, niveau de cuve entre 300 et 800](../docs/images/kibana-trafic-normal-simule.png)

*Trafic normal fabriqué : 1 maître, 0 écriture, 0 exception, 0 alerte.*

![Tableau de bord pendant les 17 scénarios : quatre indicateurs rouges et la liste des règles déclenchées](../docs/images/kibana-ecarts-simules.png)

*Les 17 scénarios en cellule simulée. Le niveau de cuve est plat : l'automate factice ne simulait pas encore la cuve.*

| Panneau | Question | Un écart veut dire |
|---|---|---|
| Maîtres actifs | Qui parle à l'automate ? | 2 : un intrus. 0 : l'IHM ou la sonde est arrêtée |
| Écritures, exceptions, alertes | S'est-il passé quelque chose ? | Tout chiffre au-dessus de 0 |
| Requêtes par fonction | Que demande-t-on ? | Une couleur de plus : une fonction jamais utilisée ici |
| Lectures FC1 par minute | L'IHM garde-t-elle son rythme ? | Creux : IHM en panne. Pic : second logiciel |
| Niveau et consignes | Que fait la cuve ? | Une ligne de consigne qui bouge : quelqu'un l'a changée |
| Règles déclenchées | Par où commencer ? | La règle, sa source et le nombre d'alertes |

Les alertes viennent de `logs-zeek.notice-*`, donc de l'intégration Zeek. L'essai a utilisé ses noms de champs, pas l'intégration elle-même : à vérifier sur le lab. Essai d'import et chiffres : [sorties](../docs/preuves/2026-12-23-kibana-import.txt).

## Mémoire nécessaire

Le PC du lab garde environ 1 Go libre quand toutes les VMs tournent ([mesure](../docs/preuves/2026-12-23-memoire-lab.txt)). Le serveur Wazuh seul demande [2 Go au minimum, 4 Go conseillés](https://documentation.wazuh.com/current/installation-guide/wazuh-server/). Un nouveau SIEM ne tient donc pas à côté des VMs actuelles sur ce PC.

## Reste à faire

Version de la stack du lab à relever, puis installation des agents, délai d'arrivée, tableau de bord sur les données du lab et chaîne jusqu'à TheHive.

[Retour à la documentation](../docs/README.md)
