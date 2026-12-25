# Cinq incidents réels et la norme IEC 62443

À quoi serviraient les règles de ce lab face à de vraies attaques, et ce qu'elles ne verraient pas.

> **Lecture honnête.** Un seul de ces incidents, FrostyGoop, utilisait Modbus. Pour les autres, la dernière colonne est une **transposition** : le même geste, refait dans ce lab. Les règles ont été éprouvées sur le vrai lab pour les écritures, les balayages, le maître inconnu et l'accès à l'API ; le redémarrage du programme (D14b) ne l'a été que sur du trafic synthétique ([matrice](matrice-couverture.md)). Les faits sont reformulés d'après les pages liées, lues le 23/12/2026 : rouvrir le lien avant d'en citer un. La [preuve de ce document](preuves/2026-12-25-incidents-regles-citees.txt) porte sur la partie lab : chaque règle citée existe et a été déclenchée.

## Les incidents

| Incident | Ce qui s'est passé | Protocole | Ma sonde aurait vu | Ma sonde n'aurait pas vu |
|---|---|---|---|---|
| **Stuxnet**, découvert en 2010 | Code injecté dans des automates Siemens S7-300 pour changer des réglages de variateurs, pendant que les opérateurs voyaient des valeurs normales enregistrées ([MITRE S0603](https://attack.mitre.org/software/S0603)) | S7, Profibus | **Transposé** : la session vers l'API 8443 et le redémarrage du programme (D13, D14b) | Les fausses valeurs : si l'automate ment, la sonde lit le même mensonge que l'IHM |
| **Industroyer**, Kiev, 17/12/2016 | Ouverture répétée des disjoncteurs d'un poste électrique ([Dragos](https://nsarchive.gwu.edu/sites/default/files/documents/3869008/Dragos-CRASHOVERRIDE-Analyzing-the-Threat-to.pdf)), en parcourant les adresses une à une ([MITRE S0604](https://attack.mitre.org/software/S0604)) | IEC 101, IEC 104, IEC 61850, OPC DA | **Transposé** : les écritures, leur répétition et le balayage (D01, D04, D08) | Les protocoles d'origine : aucune règle ici ne les lit |
| **Triton**, 2017 | Contrôleurs de sécurité Triconex visés dans une usine pétrochimique ; l'un d'eux s'est mis en sécurité et a arrêté l'usine ([MITRE C0030](https://attack.mitre.org/campaigns/C0030)) | TriStation, UDP 1502 ([MITRE S1009](https://attack.mitre.org/software/S1009)) | **Transposé** : un accès au plan d'ingénierie depuis une machine inconnue (D13) | Le trafic d'origine : `conn.log` l'enregistre, mais aucune règle ne surveille les ports autres que 502 et 8443 |
| **Oldsmar**, 05/02/2021 | Dose de soude augmentée depuis le logiciel de conduite d'une usine d'eau, corrigée par un opérateur ([FBI, CISA et autres](https://www.ic3.gov/CSA/2021/210212.pdf)). **Origine contestée**, voir plus bas | Non précisé | **Transposé** : la consigne dangereuse, même envoyée par l'IHM (D03) | L'accès à distance au poste de conduite |
| **FrostyGoop**, Ukraine, janvier 2024 | Chauffage coupé dans plus de 600 immeubles ; près de deux jours pour rétablir ([Dragos](https://hub.dragos.com/hubfs/Reports/Dragos-FrostyGoop-ICS-Malware-Intel-Brief-0724_.pdf), [MITRE C0041](https://attack.mitre.org/campaigns/C0041)) | **Modbus/TCP 502**, fonctions FC3, FC6 et FC16 | **Directement** : le maître inconnu et chaque écriture (D06, D01, D03) | L'entrée dans le réseau, peut-être par un routeur exposé, et la version plus ancienne du firmware installée sur les contrôleurs |

**Oldsmar, à citer avec prudence.** L'avis officiel parle d'un accès non autorisé, mais précise que le FBI n'a pas pu confirmer une intrusion ciblée. En 2023, l'ancien directeur municipal a attribué l'incident à un employé, et le FBI a redit ne pas pouvoir confirmer une cyberintrusion ([presse locale, 11/04/2023](https://www.tampabay28.com/news/local-news/i-team-investigates/fbi-and-former-city-manager-say-oldsmar-cyberattack-never-happened)). L'intérêt pour la détection reste entier : erreur ou attaque, la consigne dangereuse se voit de la même façon.

## Ce que j'en retiens

- **Écrire suffit.** FrostyGoop n'exploite aucune faille de Modbus : il envoie des commandes valides. Une signature de logiciel malveillant n'aide pas, une baseline si.
- **La règle « toute écriture est anormale » est un luxe de ce lab.** Dans une vraie station, l'opérateur change des consignes. Il resterait la source, la valeur et le moment.
- **Une sonde réseau ne suffit pas.** Chaque fois, une partie des faits se passe ailleurs que dans les échanges avec l'automate : poste Windows, accès distant ou programme de l'automate lui-même.

## Correspondance avec IEC 62443-3-3

Ces règles **contribuent à** ces exigences. Elles ne rendent pas le lab conforme : une sonde passive détecte, elle ne bloque rien. Intitulés : [table des matières publiée par l'ISA](https://www.isa.org/getmedia/4379f3a1-2687-4a0a-9d0f-20d743233c1b/ISA-62443-3-3_TOC.pdf) ; le texte complet de la norme, payant, n'a pas été consulté.

| Exigence | Contribution du lab | Ce qui manque |
|---|---|---|
| SR 3.1 Communication integrity | Signale une trame illisible (D15) et un rythme de requêtes anormal (D02) | Modbus/TCP n'authentifie ni ne protège les messages |
| SR 3.5 Input validation | Signale une consigne hors limites ou incohérente (D03b) | L'automate l'accepte quand même : ses consignes ne sont pas bornées, choix volontaire pour les tests |
| SR 6.1 Audit log accessibility | Journaux Zeek en JSON, hors de la cellule OT | Durées de conservation à justifier ; export vers Wazuh |
| SR 6.2 Continuous monitoring | Écoute passive permanente, 26 types d'alerte | SIEM allumé à la demande, donc pas de suivi permanent des alertes |
| SR 7.1 Denial of service protection | Signale une inondation (D11) et la perte de l'IHM (D02) | Aucune limitation du débit |

Détail des règles : [dossier de détection](dossier-detection-v4.md).

[Retour à la documentation](README.md)
