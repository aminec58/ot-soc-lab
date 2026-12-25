# CLAUDE.md — Lab OT-SOC

Contexte lu au début de chaque session. Le détail est dans `docs/` : le consulter avant d'agir, ne pas le recopier ici.

## But

Lab **défensif** de détection ICS, 100 % isolé et simulé, destiné au GitHub et au CV d'Amine Cherif. Jamais d'infrastructure réelle ; le seul trafic anormal généré sert à valider une détection.

Démarche, dans cet ordre : **baseline → règle Zeek → test → alerte vérifiée dans le SIEM**.

## Machines

| Hôte | IP | Rôle |
|---|---|---|
| ot-plc01 | 10.50.10.10 | OpenPLC Runtime v4 : Modbus 502/tcp, API HTTPS 8443/tcp |
| ot-hmi01 | 10.50.10.20 | IHM `hmi_poller.py`, seul maître Modbus autorisé, FC1 et FC3 uniquement |
| ot-test01 | 10.50.10.66 | Générateur d'écarts, hors whitelist |
| EWS (PC hôte Windows) | 10.50.10.1 | OpenPLC Editor v4, connecté seulement en session d'ingénierie |
| soc-zeek01 | 10.50.20.30 (gestion, `mgmt0`, VMnet11) | Sonde Zeek ; écoute passive de la cellule OT sur `ot-span`, sans IP |
| soc-elastic01 | 10.50.20.10 | Elasticsearch et Kibana 9.5.8, allumée à la demande |
| Wazuh / TheHive | 10.50.20.11 / .12 | Prévus, pas installés |

Cellule OT : 10.50.10.0/24 (VMnet10, sans passerelle ni DHCP). Zone SOC : 10.50.20.0/24. Schéma et choix : [docs/architecture.md](docs/architecture.md).

## Carte Modbus (unit ID 1)

| Adresses | Contenu | Effet d'une écriture |
|---|---|---|
| Coils 0–3 | pompe, vanne, alarme HH, alarme LL | Écrasée au cycle suivant (100 ms) |
| HR 0–4 | niveau (‰), débit, démarrages, état, heartbeat | Écrasée au cycle suivant (100 ms) |
| HR 1024–1027 | consignes `sp_bas` 300, `sp_haut` 800, `sp_tb` 100, `sp_th` 950 (‰) | **Prise en compte : criticité maximale** |

Tout autre unit ID reçoit l'exception 0x0B. Détail : [docs/carte-modbus.md](docs/carte-modbus.md).

## Baseline : 3 signatures, rien d'autre

1. FC1, adresse 0, quantité 4, toutes les 1 s
2. FC3, adresse 0, quantité 5, toutes les 1 s
3. FC3, adresse 1024, quantité 4, toutes les 10 s

Une seule session TCP persistante 10.50.10.20 → 10.50.10.10:502, aucune exception. Mesures et réserves : [docs/baseline.md](docs/baseline.md).

## Invariants

- **Personne n'a le droit d'écrire en Modbus**, IHM comprise : toute écriture (FC5/6/15/16) est anormale, quelle que soit l'IP source.
- Aucune route de la cellule OT vers la zone SOC.
- Les tests visent 10.50.10.10 et aucune autre cible.
- OpenPLC v4 et port 8443 uniquement : jamais la v3 ni le port 8080 dans une règle, une config ou une procédure.
- Jamais dans Git : captures réseau, journaux complets, CSV, secrets, clés. Le dépôt est public. Seuls de courts extraits relus vont dans `docs/preuves/`.

## Méthode de travail

- Proposer un plan court avant d'agir.
- Demander l'accord d'Amine avant toute commande `sudo`, tout changement réseau et toute suppression.
- Prouver chaque résultat par la sortie réelle d'une commande ; sinon écrire « à valider ».
- Expliquer le « pourquoi détection » de chaque règle : quel comportement elle révèle, et pourquoi il est anormal ici.
- Signaler les contradictions entre documents au lieu de trancher en silence.
- Répondre et documenter en français, ton sobre et professionnel.

## Commits

- En français, format Conventional Commits (`feat(zeek): …`, `docs: …`), avec un corps qui explique le pourquoi.
- Au seul nom d'Amine Cherif, avec son adresse GitHub `noreply`. Aucun trailer d'attribution : ni `Co-Authored-By`, ni autre.
- **Une preuve par commit.** Le message se termine par une ligne `Preuve: <cible>` : un fichier de `docs/preuves/` ou `docs/images/` présent dans le commit, ou l'URL d'une exécution de la CI. La CI refuse un commit sans preuve. Une preuve est une sortie ou une capture réelle, jamais recopiée ni retouchée ; sans preuve, pas de commit. Détail : [docs/preuves/README.md](docs/preuves/README.md).
- Pas de push sans l'accord d'Amine.

## Commandes utiles

```bash
# Tests unitaires de l'automate (8 attendus), sans matériel
strucpp plc/station_pompage.st --test plc/tests/test_station_pompage.st

# Analyse statique du Python
ruff check .

# Une preuve par commit, avant de pousser
python3 scripts/check_preuves.py origin/main..HEAD

# Rejeu d'une capture dans Zeek avec les règles du lab (0 = aucune notice OT)
scripts/replay.sh <capture.pcap>
```


## Documents

- [README.md](README.md) : présentation, avancement par jalon, schéma, détections visées
- [docs/README.md](docs/README.md) : sommaire de la documentation ; [docs/glossaire.md](docs/glossaire.md) : sigles
- [docs/analyse-dossiers.md](docs/analyse-dossiers.md) : ce qui est gardé, corrigé ou écarté des dossiers de référence
- [docs/dossier-detection-v4.md](docs/dossier-detection-v4.md) : règles D01 à D18, état et limites (brouillon, à valider sur le trafic réel)
- [docs/schema-logs.md](docs/schema-logs.md) : champs réels des journaux Zeek, à lire avant d'écrire une règle ou un filtre
- [docs/preuves/README.md](docs/preuves/README.md) : preuve de chaque commit et format à suivre
- [plc/README.md](plc/README.md) et [hmi/README.md](hmi/README.md) : déploiement de l'automate et de l'IHM
