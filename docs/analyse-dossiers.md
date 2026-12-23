# Analyse des dossiers de référence IA

Deux dossiers de référence « Detection Engineering ICS/OT » ont été générés pour cadrer
les jalons 2 et 3. Ce document acte ce qui est **gardé**, **corrigé** et **écarté**, pour
éviter d'importer tel quel du contenu qui ne correspond pas au lab (OpenPLC **v4**, API
**HTTPS 8443**, IHM en lecture seule, carte Modbus réelle).

Document de cadrage. Les règles qui en découlent sont dans le [dossier de détection v4](dossier-detection-v4.md), à l'état de brouillon ; les scénarios ne sont pas encore écrits. L'état réel du
lab est dans le [README](../README.md#2-où-en-est-le-lab).

## Verdict

Les deux dossiers couvrent le même terrain à des niveaux inégaux :

- **Dossier A — 26 attaques (A01–A26).** Rigoureux : distingue `modbus.log` natif et
  ICSNPP, mapping MITRE ATT&CK for ICS précis, script Zeek cohérent, section « non
  vérifié » honnête. **Base retenue.**
- **Dossier B — 27 attaques.** Version plus faible et plus floue du même contenu : une
  « attaque » qui est en réalité une technique défensive, événements Zeek imprécis, script
  réduit à un squelette SumStats. **Écarté**, sauf la table de faux positifs (redondante
  avec A).

Le lab se construit donc sur le dossier A, après les corrections ci-dessous.

## Problème majeur : v3 vs v4

Les deux dossiers ciblent OpenPLC **v3** et le plan de gestion web en **HTTP 8080 clair**.
Le lab est en **v4**, API **HTTPS 8443**. Conséquences :

- Les détections du plan d'ingénierie (brute-force `/login`, `/upload-program`,
  `/stop_plc`) et l'event Zeek `http_request` sur 8080 **ne se déclenchent pas** : en v4
  le flux est TLS, Zeek voit `ssl.log`/`conn.log`, pas d'URI en clair.
- Décision : détecter la **connexion** au plan d'ingénierie hors session planifiée
  (`ssl.log` vers 8443 depuis une IP non autorisée), et documenter l'inspection d'URI comme
  **angle mort réseau** assumé : pas d'agent Wazuh sur l'automate, pour garder la cellule
  isolée (voir [architecture](architecture.md)).

Partout où les dossiers écrivent « 8080 » ou « v3 » : à remplacer.

## Corrections à porter avant toute intégration

1. **Bornes de consignes du script Zeek.** Le script borne les adresses `0/1/2` avec des
   valeurs « bar / °C » inventées. Les registres réellement inscriptibles sont les
   consignes **1024–1027** (`%MW0–3`), en **pour-mille (0..1000)**. Les bornes doivent
   porter sur 1024–1027 et vérifier la cohérence `sp_bas < sp_haut`, `sp_tb < sp_th`.
   Voir [carte Modbus](carte-modbus.md).
2. **Scan d'Unit ID.** Le runtime v4 ne sert que l'unit 1 et renvoie `0x0B` pour tout le
   reste — c'est exactement le signal exploité. La baseline n'ayant qu'une seule unit, le
   seuil « > 3 unit IDs distincts » est sans faux positif possible ici : à présenter comme
   force de l'architecture plate.
3. **`track-memmap` ≠ détection d'écriture : script désactivé.** `modbus_register_change.log`
   se construit sur les **réponses** FC3, jamais sur les requêtes d'écriture. L'IHM relit les
   consignes 1024–1027 toutes les 10 s : une consigne modifiée durablement y apparaît, mais
   avec jusqu'à 10 s de retard et attribuée à la connexion de l'IHM, pas à celle de
   l'attaquant. Une valeur modifiée puis rétablie entre deux lectures reste invisible, tout
   comme une écriture sur les coils (FC1 non suivi). Le heartbeat (HR 4) ajoute en plus
   environ une ligne par seconde. La détection d'écriture **doit** s'appuyer sur les events de
   requête : `modbus_write_single_coil_request` (FC5), `modbus_write_single_register_request`
   (FC6), `modbus_write_multiple_coils_request` (FC15) et
   `modbus_write_multiple_registers_request` (FC16).
4. **Nommage des champs JSON Wazuh.** `id.orig_h` (clés à points) vs sous-logs ICSNPP qui
   utilisent parfois `source_h` / `destination_p` : à valider avec `wazuh-logtest` sur un
   échantillon avant de figer les `<field>`.

## Gardé

- **Prérequis d'architecture** (modbus.log natif / ICSNPP / sortie JSON) — socle du jalon 2.
- **Méthodologie baseline + table des faux positifs OT** (passerelle série renvoyant `0x0B`,
  failover IHM = nouvelle IP maître, phase transitoire / mode production) — à verser dans
  [baseline](baseline.md).
- **Analyse rétrospective des 5 incidents** (Stuxnet, Industroyer, Triton, Oldsmar,
  FrostyGoop) confrontés à la sonde — meilleur atout pédagogique. Oldsmar → règle de borne
  de consigne, FrostyGoop → règles d'écriture non autorisée. **Faits non repris
  dans ce dépôt tant qu'ils ne sont pas revérifiés** (dates, protocoles).
- **Mapping IEC 62443-3-3** (SR 1.1/1.2, 2.8, 3.1, 3.5, 6.2, 7.1) **et ANSSI** — section
  conformité crédible.
- **Feuille de route en scénarios** (un dossier par scénario : README + pcap + zeek + wazuh).

## Écarté

- Dossier B dans son entier (sauf table de faux positifs).
- Attaques sur FC propriétaires / reverse firmware : non applicables à OpenPLC, non
  vérifiables sur le lab.
- Signature Zeek de fuzzing MBAP (regex sur Protocol ID) : fragile et bruyante — reléguée
  en bonus « expert » ou coupée.
- Détection MITM / ARP spoofing présentée comme fiable : avec une sonde en promiscuité sur
  VMnet-hub, à cadrer en scénario « limites de la sonde », pas en détection fiable.

## Détections manquantes à ajouter

Deux signaux que la baseline du lab rend simples et robustes, absents des deux dossiers :

1. **Rupture de périodicité du polling.** Baseline FC1 à 1,000 s ± gigue : alerter sur un
   Δt anormal entre requêtes (injection d'un outil tiers). Signal le plus robuste sur un
   réseau OT déterministe.
2. **Écriture = anomalie par construction.** L'IHM n'émet jamais FC5/6/15/16 : « toute
   écriture, point » est une règle critique, plus simple et plus sûre que toute logique
   d'allowlist d'IP. À poser comme détection n°1.
