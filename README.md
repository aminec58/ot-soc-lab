# OT-SOC — Lab de détection ICS

[![CI](https://github.com/aminec58/ot-soc-lab/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/aminec58/ot-soc-lab/actions/workflows/ci.yml)

Supervision défensive d'une cellule industrielle simulée : un automate OpenPLC pilote une
station de pompage et dialogue en Modbus/TCP avec une IHM ; une sonde Zeek passive observe
le segment et remonte les écarts à la baseline vers une stack SIEM (Elastic, Wazuh, TheHive).
Le lab prolonge mon Home SOC vers l'OT.

> **Cadre.** Environnement 100 % isolé et simulé, aucune infrastructure réelle.
> Finalité blue team : baseline, règles de détection, tableaux de bord. Le seul trafic
> anormal généré est celui qui sert à valider les détections.

## Architecture

```text
          Zone SOC (VMnet Home SOC, 10.50.20.0/24)
     Elastic .10      Wazuh .11      TheHive .12
                         ^ logs JSON
                +--------+---------+
                | soc-zeek01       |  ens33 10.50.20.30 (gestion)
                | Zeek 9.0 LTS     |  ens37 sans IP, promisc
                +--------^---------+
                         | copie passive (VMnet = hub)
 ====== VMnet10 "OT-CELL" 10.50.10.0/24, sans GW ni DHCP ======
     |              |               |               |
  EWS .1        PLC .10          HMI .20         TEST .66
  (hôte,        OpenPLC v4       hmi_poller      (jalon 3,
  Editor v4)    502 / 8443       maître unique   hors whitelist)
```

- **Cellule OT plate** (Purdue N1–N2, une seule zone IEC 62443) sur un VMnet host-only, sans passerelle ni DHCP.
- **Sonde passive** : interface d'écoute sans IP, en promiscuité sur le segment ; sous VMware Workstation, c'est l'équivalent fonctionnel d'un port miroir.
- **Station en lecture seule** : l'IHM n'émet que FC1 et FC3 ; toute écriture est anormale par construction.

Détails : [architecture et plan d'adressage](docs/architecture.md) · [carte Modbus](docs/carte-modbus.md) · [baseline](docs/baseline.md) · [analyse des dossiers de référence](docs/analyse-dossiers.md)

## Détections visées

| Détection | Signal | Pourquoi |
|---|---|---|
| Maître Modbus non autorisé | IP source hors whitelist vers 502/tcp | Seule l'IHM interroge l'automate : tout autre client signale un poste compromis ou un intrus dans la cellule. |
| Function code anormal | FC 5/6/15/16, ou tout FC autre que 1 et 3 | La station est en lecture seule : une écriture agit sur le procédé (pompe, consignes). |
| Scan / énumération | Unit ID ≠ 1, balayage de plages de registres, réponses d'exception | Reconnaissance qui précède une action ciblée sur l'automate. |
| Valeur hors plage / rafale d'écritures | Écart aux valeurs et aux volumes de la baseline | Manipulation du procédé : une consigne de démarrage pompe passée à 0 vide la cuve jusqu'à l'alarme LL et coupe la distribution. |
| Rupture de périodicité | Intervalle de polling différent de 1 s / 10 s | Le polling OT est très régulier : une rupture trahit un maître concurrent, une injection ou une IHM tombée. |

## Structure du dépôt

```text
ot-soc-lab/
├── .github/workflows/      CI : tests de l'automate et analyse du Python
├── docs/
│   ├── architecture.md     décisions, schéma, plan d'adressage, sonde
│   ├── carte-modbus.md     coils et registres exposés par l'automate
│   ├── baseline.md         trafic de référence attendu, vérifications
│   └── analyse-dossiers.md revue des dossiers de référence IA (gardé/corrigé/écarté)
├── scripts/
│   ├── check_baseline.py   compare une capture à la baseline
│   └── README.md           capture de 24 h et vérification
├── tests/                  tests des scripts Python
├── plc/
│   ├── station_pompage.st  programme IEC 61131-3 (ST) de la station
│   ├── tests/              tests unitaires STruC++
│   └── README.md
└── hmi/
    ├── hmi_poller.py       maître Modbus/TCP de référence (lecture seule)
    ├── hmi-poller.service  unité systemd
    ├── requirements.txt
    └── README.md
```

![Automate ot-plc01 en marche : version du runtime et cycles de 100 ms](docs/images/editor-runtime-status.png)

## Démarrage

- **Automate** — compiler `plc/station_pompage.st` avec OpenPLC Editor v4 et le téléverser sur le runtime : [plc/README.md](plc/README.md)
- **IHM** — installer `hmi/hmi_poller.py` en service systemd sur ot-hmi01 : [hmi/README.md](hmi/README.md)

## Avancement

| Jalon | Contenu | État |
|---|---|---|
| 1 | Automate, IHM de référence, réseau isolé | Validé sur OpenPLC Runtime 4.4.1 : [échange Modbus conforme à la baseline](docs/baseline.md) ; capture de 24 h à faire |
| 2 | Sonde Zeek (parser Modbus + ICSNPP), export Elastic / Wazuh, dashboard OT | Cadré (dossiers de référence analysés) ; implémentation à faire |
| 3 | Règles de détection et scénarios de test documentés | À faire |
| 4 | Détection d'anomalies par IA sur `modbus.log` | À faire |

## Stack

OpenPLC Runtime v4 · OpenPLC Editor v4 (STruC++) · pymodbus · Zeek 9.0 LTS · ICSNPP-Modbus ·
Elastic / Kibana · Wazuh · TheHive · VMware Workstation

## Auteur

**Amine Cherif** — BUT Réseaux & Télécommunications, parcours Cybersécurité (IUT d'Auxerre)

[GitHub](https://github.com/aminec58) · [LinkedIn](https://www.linkedin.com/in/cherif-amine)
