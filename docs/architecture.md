# Architecture du lab

Référence du jalon 1 : réseau, rôles des machines, choix de conception. Sert de base à la sonde (jalon 2) et aux règles Zeek (jalon 3).

## Décisions

- **Automate : OpenPLC Runtime v4.** La v3 est en fin de vie (non maintenue). Le programme est compilé par OpenPLC Editor v4 (compilateur STruC++) puis téléversé sur le runtime (API HTTPS 8443). Le même fichier ST compile aussi sous MatIEC (v3).
- **Runtime en Docker `--network host`** (installeur officiel) : Modbus écoute directement sur l'IP de la VM, sans NAT.
- **Cellule OT plate** (Purdue N1–N2 dans une même zone IEC 62443), isolée sur un VMnet host-only sans passerelle ni DHCP.
- **Sonde passive** : interface d'écoute sans IP, en promiscuité sur le VMnet OT. VMware Workstation n'a pas de SPAN configurable ; une carte en promiscuité sur le même VMnet reçoit tout le trafic du segment (comportement hub), ce qui en fait l'équivalent fonctionnel d'un port miroir.
- **Station en lecture seule** : l'IHM n'émet que FC1 et FC3. Toute écriture (FC5/6/15/16) est anormale par construction.
- **Pas d'agent Wazuh sur l'automate** : pour joindre le SOC, il faudrait une seconde carte réseau sur ot-plc01, et un automate compromis pourrait servir de passage vers la zone SOC. La cellule est surveillée par la seule sonde Zeek. Contrepartie assumée : les journaux internes de la VM automate et le contenu des échanges TLS sur 8443 ne sont pas visibles.

## Schéma

Le schéma (machines, adresses, sens des flux, état d'avancement) est dans le [README](../README.md#3-architecture), en un seul exemplaire pour éviter deux versions divergentes.

## Plan d'adressage

| Segment | VMware | Hôte | IP | Rôle |
|---|---|---|---|---|
| OT-CELL | VMnet10 host-only, DHCP off | ot-plc01 | 10.50.10.10 | OpenPLC v4 : 502/tcp Modbus, 8443/tcp API Editor |
| OT-CELL | | ot-hmi01 | 10.50.10.20 | IHM de référence, seul maître Modbus autorisé |
| OT-CELL | adaptateur hôte VMnet10 | EWS (hôte Windows) | 10.50.10.1 | OpenPLC Editor v4 ; adaptateur activé seulement en session d'ingénierie |
| OT-CELL | | ot-test01 | 10.50.10.66 | Générateur d'écarts (jalon 3), hors whitelist |
| OT-CELL | | soc-zeek01 (`ot-span`) | — | Écoute passive, promiscuité, ARP off |
| SOC | VMnet11 | soc-elastic01 | 10.50.20.10 | Elasticsearch et Kibana, allumée à la demande ([installation](../siem/elastic/installation/README.md)) |
| SOC | à raccorder à VMnet11 | Wazuh / TheHive | 10.50.20.11 / .12 | Prévus, faute de mémoire sur le PC |
| SOC | VMnet11 host-only, DHCP off | soc-zeek01 (`mgmt0`) | 10.50.20.30 | Gestion de la sonde, export des logs. Ni passerelle, ni DNS |
| NAT | VMnet8 | — | DHCP | Installation, puis carte désactivée sur ot-plc01 et ot-hmi01, remplacée par VMnet11 sur soc-zeek01 |

## Isolement vérifié (23/12/2026)

- ot-plc01 et ot-hmi01 n'ont ni route par défaut, ni Internet, ni chemin vers la gestion de la sonde ([sorties](preuves/2026-12-23-isolement-cellule-ot.txt)).
- VMnet10 et VMnet11 n'ont ni DHCP ni NAT, et Windows ne route pas entre les deux.
- La sonde ne joint plus la cellule. Un premier contrôle avait trouvé un passage par le NAT de VMware : [avant et après correction](preuves/2026-12-23-isolement-sonde.txt).

**Règle à retenir** : une VM sur un réseau NAT de VMware peut joindre les réseaux host-only de l'hôte, même avec `ip_forward` à 0. Aucune VM du lab ne doit rester sur VMnet8. Les autres VMs du PC branchées sur VMnet8 sont probablement dans le même cas ; ce n'est pas testé.

## Sonde Zeek (jalon 2)

En service depuis le 23/12/2026, règles et export depuis le 25/12. Fichiers de configuration : [zeek/sonde](../zeek/sonde/README.md).

- VM `soc-zeek01` : Ubuntu Server 24.04, 2 vCPU, 1 Go RAM, 40 Go ; `mgmt0` pour la gestion, `ot-span` sur VMnet10 sans IP (promisc, `arp off`, GRO/LRO désactivés).
- Zeek 9.0 LTS (paquet OBS `zeek-9.0`, préfixe `/opt/zeek`), zeekctl en standalone sur `ot-span`, `networks.cfg` = 10.50.10.0/24.
- `local.zeek` : `policy/tuning/json-logs` (lu par Filebeat), `policy/protocols/modbus/known-masters-slaves` (known_modbus.log). `policy/protocols/modbus/track-memmap` reste désactivé : bruyant et inadapté à la détection d'écriture, voir [analyse des dossiers](analyse-dossiers.md).
- ICSNPP-Modbus (CISA) via `zkg install icsnpp-modbus` : modbus_detailed.log (adresses, quantités, valeurs) + logs mask_write / read_write_multiple / read_device_identification.
- Script de détection maison (jalon 3) → notice.log, paramétré par la baseline de l'IHM de référence.
- Export : Filebeat envoie `modbus_detailed.log` et `notice.log` à Elasticsearch ([configuration](../siem/elastic/installation/README.md)), en service depuis le 25/12/2026. Plus tard : agent Wazuh de la sonde lisant `notice.log`, règles locales, puis TheHive.
- Horloge : synchro VMware Tools sur toutes les VMs (la cellule OT n'a pas de NTP). Écart mesuré entre les trois VMs : moins de 15 ms en régime établi, mais jusqu'à 134 ms après un démarrage. Attendre 5 minutes avant de mesurer ([mesures](preuves/2026-12-23-horloge-vms.txt)).
- Baseline : 24 h de pcap sur `ot-span` (en cours, lancée le 23/12/2026), rejouée avec `zeek -Cr` pendant le développement des règles.

## Ressources de l'hôte

Le PC a 13,85 Go de RAM : ot-plc01 reçoit 1,5 Go, ot-hmi01 et soc-zeek01 1 Go chacune ([mesure](preuves/2026-12-23-memoire-lab.txt)). C'est suffisant pour le trafic actuel, mais Windows garde peu de marge. `soc-elastic01`, 2,5 Go, ne s'allume donc qu'à la demande. Si la mémoire manque, arrêter cette VM d'abord, puis la sonde : un automate ralenti fausserait la baseline.
