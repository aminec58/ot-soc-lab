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

```mermaid
flowchart TB
    subgraph OT["Cellule OT · VMnet10 · 10.50.10.0/24 · isolée, sans passerelle ni DHCP"]
        direction LR
        EWS["<b>EWS</b> (hôte Windows)<br/>10.50.10.1<br/>OpenPLC Editor v4"]
        PLC["<b>ot-plc01</b> (automate)<br/>10.50.10.10<br/>OpenPLC Runtime v4"]
        HMI["<b>ot-hmi01</b> (IHM)<br/>10.50.10.20<br/>seul maître Modbus"]
        TEST["<b>ot-test01</b> (prévu)<br/>10.50.10.66<br/>générateur d'écarts"]
        HMI -->|"Modbus/TCP 502<br/>lecture seule, FC1 et FC3"| PLC
        EWS -->|"HTTPS 8443<br/>session d'ingénierie"| PLC
        TEST -.->|"Modbus/TCP 502<br/>écarts de test"| PLC
    end

    ZEEK["<b>soc-zeek01</b> (sonde)<br/>en cours d'installation<br/>Zeek 9.0 LTS<br/>ens37 : écoute, sans IP<br/>ens33 : 10.50.20.30"]

    subgraph SOC["Zone SOC · 10.50.20.0/24"]
        direction LR
        ELASTIC["<b>Elastic / Kibana</b><br/>10.50.20.10<br/>journaux et tableau de bord"]
        WAZUH["<b>Wazuh</b><br/>10.50.20.11<br/>règles et alertes"]
        HIVE["<b>TheHive</b><br/>10.50.20.12<br/>gestion des incidents"]
        WAZUH -.->|"alertes"| HIVE
    end

    OT -.->|"copie passive<br/>sens unique"| ZEEK
    ZEEK -.->|"modbus, conn, notice<br/>(Elastic Agent)"| ELASTIC
    ZEEK -.->|"notice.log<br/>(agent de la sonde)"| WAZUH

    classDef service fill:#d1f0dc,stroke:#1a7f37,stroke-width:2px,color:#0b3d1c
    classDef encours fill:#fff1c9,stroke:#9a6700,stroke-width:2px,color:#4d3300
    classDef prevu fill:#eaeef2,stroke:#6e7781,stroke-width:1px,stroke-dasharray:5 4,color:#24292f
    class EWS,PLC,HMI service
    class ZEEK encours
    class ELASTIC,WAZUH,HIVE,TEST prevu
    style OT fill:none,stroke:#1a7f37,stroke-width:2px
    style SOC fill:none,stroke:#6e7781,stroke-width:2px,stroke-dasharray:5 4
```

**État** : vert, en service ; jaune, en cours d'installation ; gris en tirets, prévu ou à raccorder.

**Flux** : trait plein, en service ; pointillé, pas encore en service.

- **Cellule OT plate** (Purdue N1–N2, une seule zone IEC 62443) sur un VMnet host-only, sans passerelle ni DHCP.
- **Sonde passive** : interface d'écoute sans IP, en promiscuité sur le segment ; sous VMware Workstation, c'est l'équivalent fonctionnel d'un port miroir.
- **Aucune route de la cellule OT vers la zone SOC**, et pas d'agent Wazuh sur l'automate : la sonde est le seul point d'observation, et son interface d'écoute est conçue pour ne rien émettre.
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
