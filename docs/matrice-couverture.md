# Matrice de couverture

Ce que chaque règle détecte, avec quel scénario, et ce qui le prouve. La CI vérifie que les règles Zeek, les règles Wazuh, leurs niveaux et les noms des scénarios sont les mêmes ici et dans le code.

**En bref.** 26 types d'alerte Zeek, plus 2 règles Wazuh sur `conn.log`. Sur les 26, 17 se sont déclenchées sur l'essai du vrai lab, dont 2 en direct, et 2 sur une vraie panne, en direct aussi. Il en reste 7 à éprouver. Dans Kibana, sur le lab : `Unauthorized_Master`, `Write_Cyclic` ([capture](../siem/README.md#kibana--la-cellule-en-10-secondes)), `Polling_Silence` et `PLC_Restarted` ([panne du 25/12](preuves/2026-12-25-veille-et-reprise.txt)). Les règles Wazuh, elles, n'ont tourné qu'en conteneur.

| ID | Alerte Zeek | Règle Wazuh (niveau) | ATT&CK | Scénario | Preuve | Délai |
|---|---|---|---|---|---|---|
| D01, D03a, D10 | `Write_Setpoint` | 110601 (14) | T1692.001, T0836 | `ecriture-consigne`, `ecriture-deguisee` | Rejeu | 0 s |
| D03b | `Unsafe_Setpoint` | 110604 (15) | T0836, T0838 | `consigne-dangereuse` | Rejeu | 0 s |
| D01, D04 | `Write_Cyclic` | 110605 (13) | T1692.001, T0806 | `ecriture-coil` | **Direct** | 0,35 s |
| D01, D04b | `Write_Unmapped` | 110623 (12) | T1692.001 | `ecriture-hors-carte` | Rejeu | 0 s |
| D04 | `Write_Burst` | 110624 (12) | T0806 | `rafale-ecritures` | Rejeu | 1,8 s |
| D02 | `Polling_Too_Early` | 110602 (10) | T0830, T0802 | À jouer depuis `ot-hmi01` | Synthétique | — |
| D02 | `Polling_Silence` | 110603 (10) | T0815 | Mise en veille du PC, les 24 et 25/12 | **Direct** | 3 s |
| D02 | `Polling_Too_Slow` | 110630 (8) | T0815 | À jouer depuis `ot-hmi01` | Synthétique | — |
| D05a | `Invalid_Unit_ID` | 110606 (8) | T0846 | `balayage-unit` | Rejeu | 0 s |
| D05b | `Unit_ID_Scan` | 110607 (10) | T0846 | `balayage-unit` | Rejeu | 0,02 s |
| D06 | `Unauthorized_Master` | 110608 (11) | T0848 | Tous | **Direct** | 0,35 s |
| D07 | `Unexpected_Read_Function` | 110609 (8) | T0861 | `fonction-de-lecture` | Rejeu | 0 s |
| D08a | `Out_Of_Map_Read` | 110610 (8) | T0861 | `balayage-registres` | Rejeu | 0 s |
| D08 | `Unknown_Read_Signature` | 110625 (8) | T0861 | `forme-inconnue` | Rejeu | 0 s |
| D08b | `Read_Scan` | 110626 (10) | T0861 | `balayage-registres` | Rejeu | 0,01 s |
| D08b | `Exception_Scan` | 110611 (10) | T0888, T0861 | `rafale-exceptions` | Rejeu | 0,01 s |
| D09 | `Recon_Function` | 110612 (10) | T0888 | `identification` | Rejeu | 0 s |
| D11 | `Request_Flood` | 110613 (11) | T0814 | `inondation` | Rejeu | 2,6 s |
| D13 | `Engineering_Access` | 110616 (5) | T0886 | À jouer depuis le poste d'ingénierie | Cellule simulée | — |
| D13 | `Engineering_Access_Unknown_Host` | 110617 (13) | T0886, T0843 | `acces-api` | Rejeu | 0,03 s |
| D13 | `Engineering_Burst` | 110627 (10) | T0886 | Aucun | Synthétique | — |
| D14a | `Heartbeat_Frozen` | 110618 (12) | T0858, T0816 | À jouer avec OpenPLC Editor | Synthétique | — |
| D14b | `PLC_Restarted` | 110628 (12) | T0816, T0843 | Redémarrage de l'automate, le 25/12 | **Direct** | Moins de 1 s |
| D15 | `Malformed_Frame` | 110621 (12) | T0866 | `trame-illisible` | Rejeu | 0 s |
| D17 | `Pump_Short_Cycling` | 110629 (12) | T0831 | À jouer avec OpenPLC Editor | Synthétique | — |
| D18 | `Level_Frozen` | 110631 (12) | T0832 | À jouer avec OpenPLC Editor | Synthétique | — |
| D12 | Aucune : `conn.log` | 110614 (10) | T0846 | `connexions-coupees` | Conteneur | — |
| D12 | Aucune : `conn.log` | 110615 (11) | T0814 | `sessions-vides` | Conteneur | — |

Techniques de MITRE ATT&CK for ICS v20.1. Le « pourquoi » de chaque règle est dans le [dossier de détection](dossier-detection-v4.md).

**Lire la colonne « Preuve »,** de la plus forte à la plus faible :

| Mot | Sens |
|---|---|
| **Direct** | Alerte écrite par le Zeek en service, sur le vrai lab : [écriture](preuves/2026-12-25-alerte-en-direct.txt), [panne](preuves/2026-12-25-veille-et-reprise.txt) |
| Rejeu | Écart joué sur le vrai lab, capture jugée après coup : [sortie](preuves/2026-12-25-essai-rejeu.txt) |
| Conteneur | Vraies connexions de l'essai, lues par un Wazuh en conteneur : [sortie](preuves/2026-12-25-wazuh-d12-conn-reel.txt) |
| Cellule simulée | Vraie session TLS, mais entre deux conteneurs : [sortie](preuves/2026-12-23-zeek-en-direct.txt) |
| Synthétique | Paquets fabriqués par les [tests](../tests/test_zeek_detect.py), jamais vus sur le lab |

**Lire la colonne « Délai ».** En direct, c'est le temps entre le paquet et l'écriture de l'alerte. En rejeu, c'est le temps entre la première requête du scénario et le paquet qui déclenche l'alerte ([calcul](preuves/2026-12-25-delais-notices.txt)). Les deux ne se comparent pas : un rejeu ne mesure pas l'écriture du journal.

## Ce que je ne détecte pas

- **Relais rapide entre l'IHM et l'automate.** L'IHM garde une échéance fixe : quelques millisecondes de plus par échange ne changent pas son rythme. Piste non essayée : suivre le délai de réponse ou l'adresse MAC.
- **IHM usurpée et bien synchronisée.** Avec l'adresse de l'IHM, le bon rythme et les trois bonnes lectures, rien ne la distingue. Elle est vue dès qu'elle écrit.
- **Contenu du port 8443.** Le trafic est chiffré : un nouveau programme se voit par la session, puis par le redémarrage, pas par son contenu.
- **Consigne changée discrètement par l'API.** Aucune écriture Modbus. D17 ne la voit que si la pompe démarre trop souvent.
- **Valeurs fausses mais plausibles.** Un niveau inventé qui bouge normalement passe inaperçu.
- **Actions locales sur l'automate**, sans trafic réseau.

[Retour au sommaire](README.md)
