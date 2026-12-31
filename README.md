# OT-SOC — Lab de détection ICS

[![CI](https://github.com/aminec58/ot-soc-lab/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/aminec58/ot-soc-lab/actions/workflows/ci.yml)

**Un automate industriel obéit à quiconque lui parle en Modbus : ce protocole n'a pas de mot de passe. Comment repérer celui qui n'a rien à faire là ?** Ce lab reconstitue une petite station de pompage et construit la surveillance qui doit répondre à cette question.

![La cellule industrielle à gauche : IHM, réseau, automate, cuve et pompe. À droite, la sonde Zeek reçoit une copie du trafic et la transmet au SIEM.](docs/illustrations/lab.png)

*Le lab, de la station de pompage (à gauche) à la surveillance (à droite). Illustration simplifiée : tout tourne en machines virtuelles.*

> **Cadre.** Projet personnel et **défensif**, 100 % isolé et simulé, sans aucune infrastructure réelle.
> Le seul trafic anormal généré sert à valider les détections.

## Sommaire

1. [Le projet en une minute](#1-le-projet-en-une-minute)
2. [Où en est le lab](#2-où-en-est-le-lab)
3. [Architecture](#3-architecture)
4. [Comment repérer une anomalie](#4-comment-repérer-une-anomalie)
5. [Essayer sans matériel](#5-essayer-sans-matériel)
6. [Monter le lab](#6-monter-le-lab)
7. [Organisation du dépôt](#7-organisation-du-dépôt)
8. [Documentation](#8-documentation)

---

## 1. Le projet en une minute

- Un **automate** (l'ordinateur qui commande une machine) pilote une cuve et sa pompe. Il remplit la cuve quand elle est basse et s'arrête quand elle est haute.
- Une **IHM** (l'écran de l'opérateur) lui demande ses valeurs chaque seconde. Elle ne fait que **lire** : elle n'envoie jamais d'ordre.
- Une **sonde** reçoit une copie de tout ce qui passe sur ce réseau, sans jamais y parler. Elle doit signaler ce qui sort de l'habitude à un **SIEM**, l'outil qui centralise les alertes.

L'idée tient en une phrase : **ce réseau répète toujours la même chose, donc tout ce qui change est suspect.**

| Étape | Ce qu'on fait | Où |
|---|---|---|
| **Mesurer** le trafic normal | Relever qui parle, pour dire quoi, à quel rythme | [docs/baseline.md](docs/baseline.md) |
| **Détecter** les écarts | Écrire une règle Zeek par comportement anormal | [brouillon](docs/dossier-detection-v4.md), à valider |
| **Vérifier** l'alerte | Provoquer l'écart et retrouver l'alerte dans le SIEM | [première alerte dans Kibana](siem/README.md#kibana--la-cellule-en-10-secondes) |

Un sigle inconnu ? Voir le [glossaire](docs/glossaire.md).

---

## 2. Où en est le lab

État au 25/12/2026. Chaque commit renvoie à sa [preuve](docs/preuves/README.md) ; ce qui n'est pas prouvé est écrit « à faire ».

| Jalon | Déjà vérifié | Reste à faire |
|---|---|---|
| **1. Station de pompage** | Automate et IHM en service ; [10 minutes de trafic conformes](docs/preuves/2026-12-23-check-baseline-600-cycles.txt) ; [23 h de trafic mesurées](docs/preuves/2026-12-24-periodicite-24h.txt), 0 écriture ; [8 tests de l'automate](docs/preuves/2026-12-23-ci-automate-8-tests.txt) | — |
| **2. Sonde et SIEM** | Sonde Zeek en service, [0 paquet émis](docs/preuves/2026-12-23-sonde-carte-ecoute.txt) ; [10 minutes de trafic vues sans perte](docs/preuves/2026-12-23-sonde-trafic-modbus.txt) ; [coupure de l'automate observée](docs/preuves/2026-12-23-reprise-apres-coupure.txt) ; [Kibana alimenté par la sonde](siem/README.md#kibana--la-cellule-en-10-secondes), [252 346 échanges, aucun perdu](docs/preuves/2026-12-25-siem-donnees.txt), [aucun non plus après 5 jours d'arrêt](docs/preuves/2026-12-30-rattrapage-kibana.txt), [alerte reçue en 2 à 3 s](docs/images/kibana-delai-alertes.jpg) | Wazuh et TheHive |
| **3. Détections** | Brouillon des règles Zeek et Wazuh, [17 écarts joués sur le vrai lab](docs/preuves/2026-12-25-essai-rejeu.txt) : 15 signalés par Zeek, 2 visibles seulement dans `conn.log`, [retrouvés dans Kibana](siem/README.md#les-connexions-sans-échange) ; [une écriture signalée en direct](docs/preuves/2026-12-25-alerte-en-direct.txt) en 0,35 s ; [arrêt puis redémarrage de l'automate signalés](docs/preuves/2026-12-25-veille-et-reprise.txt) lors d'une vraie panne ; [aucune fausse alerte sur 23 h de trafic réel](docs/preuves/2026-12-24-rejeu-seuils-50ms.txt), en rejeu ; en direct, [un gel de la sonde](docs/dossier-detection-v4.md#limites-connues) a levé deux fausses alertes | Les autres écarts jusqu'à Kibana, en direct. Pour ces 2 écarts, la règle Wazuh est [essayée en conteneur](docs/preuves/2026-12-25-wazuh-d12-conn-reel.txt) |
| **4. Bonus IA** | Modèle [entraîné sur 23 h réelles](ml/README.md) : il manque [les écarts joués sur le vrai lab](docs/preuves/2026-12-25-ia-ecarts-reels.txt), [les règles en voient 15 sur 17](docs/ia-evaluation.md) ; [score en continu](ml/README.md#en-continu-sur-la-sonde) sur la sonde, une écriture vue dans Kibana en 7 s | Fausses alertes du score [corrigées](docs/preuves/2026-12-25-score-retard-isole.txt), [aucune en 6 h 10 de trafic neuf](docs/preuves/2026-12-30-score-pauses.txt) ; à mesurer sur plusieurs jours |

![Automate ot-plc01 en marche : version du runtime et cycles de 100 ms](docs/images/editor-runtime-status.png)

*L'automate en marche, vu depuis OpenPLC Editor.*

---

## 3. Architecture

```mermaid
flowchart TB
    subgraph OT["Cellule OT · VMnet10 · 10.50.10.0/24 · isolée, sans passerelle ni DHCP"]
        direction LR
        EWS["<b>EWS</b> (hôte Windows)<br/>10.50.10.1<br/>OpenPLC Editor v4"]
        PLC["<b>ot-plc01</b> (automate)<br/>10.50.10.10<br/>OpenPLC Runtime v4"]
        HMI["<b>ot-hmi01</b> (IHM)<br/>10.50.10.20<br/>seul maître Modbus"]
        TEST["<b>ot-test01</b><br/>10.50.10.66<br/>générateur d'écarts"]
        HMI -->|"Modbus/TCP 502<br/>lecture seule, FC1 et FC3"| PLC
        EWS -->|"HTTPS 8443<br/>session d'ingénierie"| PLC
        TEST -.->|"Modbus/TCP 502<br/>écarts de test"| PLC
    end

    ZEEK["<b>soc-zeek01</b> (sonde)<br/>Zeek 9.0 LTS<br/>ot-span : écoute, sans IP<br/>mgmt0 : gestion"]

    subgraph SOC["Zone SOC · 10.50.20.0/24"]
        direction LR
        ELASTIC["<b>Elastic / Kibana</b><br/>10.50.20.10<br/>journaux et tableau de bord"]
        WAZUH["<b>Wazuh</b><br/>10.50.20.11<br/>règles et alertes"]
        HIVE["<b>TheHive</b><br/>10.50.20.12<br/>gestion des incidents"]
        WAZUH -.->|"alertes"| HIVE
    end

    OT -->|"copie passive<br/>sens unique"| ZEEK
    ZEEK -->|"modbus_detailed, notice<br/>(Filebeat)"| ELASTIC
    ZEEK -.->|"notice.log<br/>(agent de la sonde)"| WAZUH

    classDef service fill:#d1f0dc,stroke:#1a7f37,stroke-width:2px,color:#0b3d1c
    classDef prevu fill:#eaeef2,stroke:#6e7781,stroke-width:1px,stroke-dasharray:5 4,color:#24292f
    class EWS,PLC,HMI,ZEEK,ELASTIC service
    class WAZUH,HIVE,TEST prevu
    style OT fill:none,stroke:#1a7f37,stroke-width:2px
    style SOC fill:none,stroke:#6e7781,stroke-width:2px,stroke-dasharray:5 4
```

**État** : vert, en service ; gris en tirets, prévu ou à raccorder.

**Flux** : trait plein, en service ; pointillé, pas encore en service.

- **Cellule isolée** : pas de passerelle, pas de DHCP, et aucune route vers la zone SOC.
- **Sonde passive** : sa carte d'écoute n'a pas d'adresse IP. Sous VMware Workstation, une carte en promiscuité joue le rôle d'un port miroir.
- **Pas d'agent Wazuh sur l'automate** : il ouvrirait un passage entre la cellule et le SOC. La sonde est le seul point d'observation.

Raisons de ces choix et plan d'adressage : [docs/architecture.md](docs/architecture.md).

---

## 4. Comment repérer une anomalie

![À gauche, seule l'IHM lit l'automate et la cuve garde un niveau normal. À droite, un intrus écrit une consigne et la cuve se vide.](docs/illustrations/normal-anormal.png)

*À droite, un intrus met à 0 la consigne de démarrage de la pompe : la cuve descend jusqu'à l'alarme basse et la distribution se coupe. Cet effet est vérifié par un [test du programme](docs/preuves/2026-12-23-ci-automate-8-tests.txt), pas encore par une attaque simulée sur le réseau. Un effet proche l'est : une consigne modifiée depuis `ot-test01` a [démarré la pompe trop tôt](docs/preuves/2026-12-25-consigne-effet-pompe.txt).*

### Le trafic normal, mesuré

Sortie réelle de [`check_baseline.py`](scripts/README.md) sur 10 minutes de trafic entre l'IHM et l'automate :

```text
Modbus   : 1260 requetes, 1260 reponses, 1 session(s) TCP
Maitres  : 10.50.10.20
Ecritures : 0, exceptions : 0
CONFORME a la baseline
```

*Extrait de la [sortie complète](docs/preuves/2026-12-23-check-baseline-600-cycles.txt).* L'IHM interroge l'automate toutes les 1,0000 s en moyenne, avec un écart-type de 1,42 ms. Détail et réserves : [docs/baseline.md](docs/baseline.md).

### Les écarts à détecter

Ces règles existent à l'état de [brouillon](docs/dossier-detection-v4.md). Rejouées, elles ne lèvent [aucune fausse alerte sur 23 h de trafic réel](docs/preuves/2026-12-24-rejeu-regles-24h.txt) ; sur [17 écarts joués sur le vrai lab](docs/preuves/2026-12-25-essai-rejeu.txt), 15 lèvent une notice et 2 ne se voient que dans `conn.log`. En direct, une écriture non autorisée est signalée en 0,35 s, puis visible dans Kibana. Les techniques renvoient à MITRE ATT&CK for ICS (v20.1). Version complète, avec les angles morts : [matrice de couverture](docs/matrice-couverture.md).

![Deux alertes de Zeek après une écriture depuis 10.50.10.66 : maître non autorisé et écriture sur un coil](docs/images/zeek-alerte-en-direct.png)

*Sur la sonde, le 25/12/2026 : une seule écriture envoyée par `ot-test01`, deux alertes.*

![La même écriture dans Kibana : deux maîtres au lieu d'un, une écriture au lieu de zéro, deux alertes](docs/images/kibana-alerte.png)

*La même écriture dans Kibana.*

| Détection | Signal | Pourquoi | ATT&CK |
|---|---|---|---|
| Maître Modbus non autorisé | IP source hors whitelist vers 502/tcp | Seule l'IHM interroge l'automate : tout autre client signale un poste compromis ou un intrus dans la cellule. | [T0848](https://attack.mitre.org/techniques/T0848/) Rogue Master |
| Function code anormal | FC 5/6/15/16, ou tout FC autre que 1 et 3 | La station est en lecture seule : toute écriture est anormale, et celle d'une consigne change la marche de la pompe. | [T1692.001](https://attack.mitre.org/techniques/T1692/001/) Unauthorized Message: Command Message |
| Scan / énumération | Unit ID ≠ 1, balayage de plages de registres, réponses d'exception | Reconnaissance qui précède une action ciblée sur l'automate. | [T0846](https://attack.mitre.org/techniques/T0846/) Remote System Discovery, [T0861](https://attack.mitre.org/techniques/T0861/) Point & Tag Identification |
| Valeur hors plage / rafale d'écritures | Écart aux valeurs et aux volumes de la baseline | Manipulation du procédé : une consigne de démarrage pompe passée à 0 vide la cuve jusqu'à l'alarme LL et coupe la distribution. | [T0836](https://attack.mitre.org/techniques/T0836/) Modify Parameter, [T0806](https://attack.mitre.org/techniques/T0806/) Brute Force I/O |
| Rupture de périodicité | Intervalle de polling différent de 1 s / 10 s | Le polling OT est très régulier : une rupture trahit un maître concurrent, une injection ou une IHM tombée. | Selon la cause : symptôme, pas une technique |

---

## 5. Essayer sans matériel

Le script de contrôle se teste sur n'importe quel PC Linux, macOS ou WSL avec Python 3, sans dépendance à installer :

```bash
git clone https://github.com/aminec58/ot-soc-lab.git && cd ot-soc-lab
make test
```

`make test` lance les tests Python, puis les 8 tests de l'automate si [STruC++](https://github.com/Autonomy-Logic/STruCpp) 0.7.0 est installé. La même vérification tourne sur GitHub à chaque pull request.

---

## 6. Monter le lab

1. **Réseau** : dans VMware Workstation, créer VMnet10 en host-only, sans DHCP. Adresses fixes selon le [plan d'adressage](docs/architecture.md#plan-dadressage).
2. **VMs** : deux Ubuntu Server 24.04, `ot-plc01` et `ot-hmi01` (2 vCPU et 2 Go chacune lors des mesures). Une carte NAT sert à l'installation, puis elle est désactivée : la cellule n'a plus d'accès Internet.
3. **Automate** : compiler `plc/station_pompage.st` avec OpenPLC Editor v4 et le téléverser sur le runtime : [plc/README.md](plc/README.md)
4. **IHM** : installer `hmi/hmi_poller.py` en service systemd sur ot-hmi01 : [hmi/README.md](hmi/README.md)
5. **Contrôle** : comparer le trafic aux trois signatures de la [baseline](docs/baseline.md).

---

## 7. Organisation du dépôt

```text
ot-soc-lab/
├── .github/workflows/      CI : tests de l'automate et analyse du Python
├── README.md               vous êtes ici
├── Makefile                raccourcis : make test, make lint, make preuves
├── CLAUDE.md               contexte et règles de travail pour Claude Code
├── ruff.toml               règles d'analyse du Python
├── docs/                   toute la documentation (sommaire : docs/README.md)
│   ├── illustrations/      dessins explicatifs, sans valeur de preuve
│   ├── images/             captures d'écran du lab
│   ├── preuves/            preuve de chaque commit
│   ├── architecture.md     décisions, schéma, plan d'adressage, sonde
│   ├── carte-modbus.md     coils et registres exposés par l'automate
│   ├── baseline.md         trafic de référence attendu, vérifications
│   ├── glossaire.md        chaque sigle en mots simples
│   ├── schema-logs.md      champs réels des journaux de la sonde
│   ├── dossier-detection-v4.md  règles D01 à D18 : pourquoi, état, limites (brouillon)
│   ├── matrice-couverture.md  règle, scénario, preuve, technique ATT&CK, angles morts
│   ├── ia-evaluation.md    l'IA comparée aux règles
│   ├── incidents-et-iec62443.md  cinq incidents réels face aux règles du lab
│   └── analyse-dossiers.md revue des dossiers de référence IA (gardé/corrigé/écarté)
├── scripts/
│   ├── check_baseline.py   compare une capture à la baseline
│   ├── check_preuves.py    vérifie que chaque commit a sa preuve
│   ├── replay.sh           rejoue une capture dans Zeek avec les règles
│   └── README.md           capture de 24 h et vérification
├── zeek/                   règles de détection (brouillon) et valeurs du lab
│   └── sonde/              configuration de la sonde soc-zeek01 et mise en service
├── siem/                   Wazuh et Elastic : règles, lecture des journaux (brouillon)
├── ml/                     détection d'anomalies
├── tests/                  tests des scripts Python et des règles
│   └── scenarios/          écarts à provoquer sur le lab, et leur vérification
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

---

## 8. Documentation

| Vous cherchez… | Lisez |
|---|---|
| Un sigle ou un mot technique | [Glossaire](docs/glossaire.md) |
| Les choix de conception et les adresses | [Architecture](docs/architecture.md) |
| Ce que contient chaque registre de l'automate | [Carte Modbus](docs/carte-modbus.md) |
| Le trafic normal et ses mesures | [Baseline](docs/baseline.md) |
| Les champs des journaux de la sonde | [Schéma des journaux](docs/schema-logs.md) |
| Les règles de détection et leur raison d'être | [Dossier de détection](docs/dossier-detection-v4.md) |
| La preuve de ce qui est affirmé ici | [Preuves](docs/preuves/README.md) |
| Installer l'automate, l'IHM ou la sonde | [Automate](plc/README.md) · [IHM](hmi/README.md) · [Sonde](zeek/sonde/README.md) |
| Contrôler une capture réseau | [Scripts](scripts/README.md) |

**Outils** : OpenPLC Runtime et Editor v4 (STruC++) · pymodbus · Zeek 9.0 LTS · ICSNPP-Modbus · Elastic / Kibana · Wazuh · TheHive · VMware Workstation

## Auteur

**Amine Cherif** — BUT Réseaux & Télécommunications, parcours Cybersécurité (IUT d'Auxerre)

[GitHub](https://github.com/aminec58) · [LinkedIn](https://www.linkedin.com/in/cherif-amine)
