# OT-SOC — Lab de détection ICS

[![CI](https://github.com/aminec58/ot-soc-lab/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/aminec58/ot-soc-lab/actions/workflows/ci.yml)

Supervision défensive d'une cellule industrielle simulée : un automate OpenPLC pilote une
station de pompage et dialogue en Modbus/TCP avec une IHM. L'objectif : une sonde Zeek passive
observe le segment et remonte les écarts à la baseline vers une stack SIEM (Elastic, Wazuh,
TheHive). Le lab prolonge mon Home SOC vers l'OT.

**Où en est le lab** (23/12/2026) : l'automate et l'IHM échangent en continu et le trafic normal
est mesuré. La sonde est en cours d'installation ; les règles de détection et le raccordement au
SIEM restent à faire. Détail dans [Avancement](#avancement).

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

## Résultats mesurés

Dix minutes de trafic réel entre l'IHM et l'automate (600 cycles, 23/12/2026) :

| Mesure | Résultat |
|---|---|
| Intervalle de polling FC1 | 1,0000 s en moyenne, écart-type 1,42 ms, maximum 1,009 s |
| Sessions TCP | 1 seule, persistante |
| Fonctions Modbus vues | FC1 et FC3 uniquement |
| Écritures, exceptions, retransmissions | Aucune |

Cette régularité est la base de la détection : dans un trafic aussi répétitif, un maître de plus, une écriture ou un rythme cassé doit ressortir. C'est ce que les tests du jalon 3 vérifieront. Méthode, mesures complètes et réserves : [docs/baseline.md](docs/baseline.md).

## Détections visées

Aucune de ces règles n'est encore écrite : elles arrivent au jalon 3, chacune avec son scénario de test. Les techniques renvoient à MITRE ATT&CK for ICS (v20.1).

| Détection | Signal | Pourquoi | ATT&CK |
|---|---|---|---|
| Maître Modbus non autorisé | IP source hors whitelist vers 502/tcp | Seule l'IHM interroge l'automate : tout autre client signale un poste compromis ou un intrus dans la cellule. | [T0848](https://attack.mitre.org/techniques/T0848/) Rogue Master |
| Function code anormal | FC 5/6/15/16, ou tout FC autre que 1 et 3 | La station est en lecture seule : toute écriture est anormale, et celle d'une consigne change la marche de la pompe. | [T1692.001](https://attack.mitre.org/techniques/T1692/001/) Unauthorized Message: Command Message |
| Scan / énumération | Unit ID ≠ 1, balayage de plages de registres, réponses d'exception | Reconnaissance qui précède une action ciblée sur l'automate. | [T0846](https://attack.mitre.org/techniques/T0846/) Remote System Discovery, [T0861](https://attack.mitre.org/techniques/T0861/) Point & Tag Identification |
| Valeur hors plage / rafale d'écritures | Écart aux valeurs et aux volumes de la baseline | Manipulation du procédé : une consigne de démarrage pompe passée à 0 vide la cuve jusqu'à l'alarme LL et coupe la distribution. | [T0836](https://attack.mitre.org/techniques/T0836/) Modify Parameter, [T0806](https://attack.mitre.org/techniques/T0806/) Brute Force I/O |
| Rupture de périodicité | Intervalle de polling différent de 1 s / 10 s | Le polling OT est très régulier : une rupture trahit un maître concurrent, une injection ou une IHM tombée. | Selon la cause : symptôme, pas une technique |

## Structure du dépôt

```text
ot-soc-lab/
├── .github/workflows/      CI : tests de l'automate et analyse du Python
├── CLAUDE.md               contexte et règles de travail pour Claude Code
├── ruff.toml               règles d'analyse du Python
├── docs/
│   ├── images/             captures d'écran du lab
│   ├── architecture.md     décisions, schéma, plan d'adressage, sonde
│   ├── carte-modbus.md     coils et registres exposés par l'automate
│   ├── baseline.md         trafic de référence attendu, vérifications
│   └── analyse-dossiers.md revue des dossiers de référence IA (gardé/corrigé/écarté)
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

**Sans matériel**, la logique de l'automate se teste avec [STruC++](https://github.com/Autonomy-Logic/STruCpp) 0.7.0 (8 tests, rejoués par la CI) :

```bash
strucpp plc/station_pompage.st --test plc/tests/test_station_pompage.st
```

**Lab complet**, dans cet ordre :

1. **Réseau** : dans VMware Workstation, créer VMnet10 en host-only, sans DHCP. Adresses fixes selon le [plan d'adressage](docs/architecture.md#plan-dadressage).
2. **VMs** : deux Ubuntu Server 24.04, `ot-plc01` et `ot-hmi01` (2 vCPU et 2 Go chacune lors des mesures). Une carte NAT sert à l'installation, puis elle est désactivée : la cellule n'a plus d'accès Internet.
3. **Automate** : compiler `plc/station_pompage.st` avec OpenPLC Editor v4 et le téléverser sur le runtime : [plc/README.md](plc/README.md)
4. **IHM** : installer `hmi/hmi_poller.py` en service systemd sur ot-hmi01 : [hmi/README.md](hmi/README.md)
5. **Contrôle** : comparer le trafic aux trois signatures de la [baseline](docs/baseline.md).

## Avancement

| Jalon | Contenu | État |
|---|---|---|
| 1 | Automate, IHM de référence, réseau isolé | Validé sur OpenPLC Runtime 4.4.1 : [échange Modbus conforme à la baseline](docs/baseline.md) ; capture de 24 h à faire |
| 2 | Sonde Zeek (parser Modbus + ICSNPP), export Elastic / Wazuh, dashboard OT | En cours : sonde en cours d'installation ; export et dashboard à faire |
| 3 | Règles de détection et scénarios de test documentés | À faire |
| 4 | Détection d'anomalies par IA sur `modbus.log` | À faire |

## Stack

OpenPLC Runtime v4 · OpenPLC Editor v4 (STruC++) · pymodbus · Zeek 9.0 LTS · ICSNPP-Modbus ·
Elastic / Kibana · Wazuh · TheHive · VMware Workstation

## Auteur

**Amine Cherif** — BUT Réseaux & Télécommunications, parcours Cybersécurité (IUT d'Auxerre)

[GitHub](https://github.com/aminec58) · [LinkedIn](https://www.linkedin.com/in/cherif-amine)
