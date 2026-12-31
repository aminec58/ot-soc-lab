# Dossier de détection OpenPLC v4

Les 16 détections du dossier de référence (D01 à D16), corrigées pour ce lab, deux ajoutées (D17 et D18), et l'état de chacune.

> **Brouillon.** Rejouées sur la sonde, les règles ne lèvent [aucune notice sur 23 h de trafic réel](preuves/2026-12-24-rejeu-regles-24h.txt), ni sur les [600 cycles de référence](preuves/2026-12-24-rejeu-regles-600-cycles.txt). Sur la suite de la capture, `Polling_Silence` signale la vraie panne causée par la mise en veille du PC. L'alerte ne se répète pas pendant les 2 h de panne. Même résultat [avec la tolérance de D02 resserrée](preuves/2026-12-24-rejeu-seuils-50ms.txt) (voir [Seuils](#seuils)).
>
> **Écarts joués sur le vrai lab le 25/12/2026** depuis `ot-test01` : [17 scénarios, 0 écart avec l'attendu](preuves/2026-12-25-essai-rejeu.txt). Quinze lèvent une notice ; les deux de D12 ne se voient que dans `conn.log`. Ces résultats viennent du rejeu de la capture. **En direct**, une écriture sur un coil est [signalée 0,35 s plus tard](preuves/2026-12-25-alerte-en-direct.txt), après [11 minutes de trafic normal sans alerte](preuves/2026-12-25-regles-en-direct.txt). Les règles Wazuh sont testées avec un Wazuh 4.14.1 en conteneur, pas sur le manager du lab.

| Fichier | Rôle |
|---|---|
| [zeek/ot-modbus-detect.zeek](../zeek/ot-modbus-detect.zeek) | Les règles, chacune avec son « pourquoi » |
| [zeek/ot-modbus-lab.zeek](../zeek/ot-modbus-lab.zeek) | Les adresses et signatures du lab ; c'est lui que `local.zeek` charge |
| [siem/wazuh/local_rules_ot.xml](../siem/wazuh/local_rules_ot.xml) | Une règle Wazuh par type de notice, niveau justifié |
| [tests/test_zeek_detect.py](../tests/test_zeek_detect.py) | Trafic normal sans notice, puis un écart par scénario |
| [tests/scenarios](../tests/scenarios/README.md) | Les écarts à provoquer depuis ot-test01, et la comparaison avec ce que Zeek a vu |

## Les détections

Techniques vérifiées dans MITRE ATT&CK for ICS v20.1.

| ID | Comportement révélé | Pourquoi c'est anormal ici | Notice Zeek | ATT&CK | Niveau Wazuh |
|---|---|---|---|---|---|
| D01 | Écriture Modbus | Personne n'a le droit d'écrire, IHM comprise : une seule écriture suffit | Une des trois ci-dessous | T1692.001 | 12 à 14 |
| D03a | Écriture d'une consigne (HR 1024–1027) | Seules adresses dont l'effet dure : la pompe change de comportement | `Write_Setpoint` | T0836 | 14 |
| D04 | Écriture d'un coil 0–3 ou HR 0–4 | Effacée en 100 ms : seul un forçage en boucle a un effet | `Write_Cyclic` | T0806 | 13 |
| D04b | Écriture ailleurs | Adresse que la station n'utilise pas | `Write_Unmapped` | T1692.001 | 12 |
| D03b | Consigne dangereuse | Au-delà de 1000 ‰, ou ordre `sp_tb ≤ sp_bas < sp_haut ≤ sp_th` rompu | `Unsafe_Setpoint` | T0836, T0838 | 15 |
| — | Rafale d'écritures | Répéter est nécessaire pour tenir un actionneur | `Write_Burst` | T0806 | 12 |
| D02 | Requête FC1 trop tôt | L'IHM lit toutes les 1,000 s : une requête de plus vient d'un autre logiciel | `Polling_Too_Early` | T0830, T0802 | 10 |
| D02 | Silence de l'IHM | L'opérateur ne voit plus le procédé | `Polling_Silence` | T0815 | 10 |
| D02 | IHM ralentie | 30 intervalles de suite trop longs : machine surchargée, l'opérateur voit la station en retard | `Polling_Too_Slow` | T0815 | 8 |
| D05a | Unit ID différent de 1 | L'automate ne sert que l'unit 1 | `Invalid_Unit_ID` | T0846 | 8 |
| D05b | Balayage d'unit ID | Recherche d'équipements | `Unit_ID_Scan` | T0846 | 10 |
| D06 | Maître non autorisé | Un seul client légitime, connu | `Unauthorized_Master` | T0848 | 11 |
| D07 | Lecture FC2 ou FC4 | L'IHM n'utilise que FC1 et FC3 | `Unexpected_Read_Function` | T0861 | 8 |
| D08a | Lecture hors carte | L'IHM ne lit jamais ces adresses | `Out_Of_Map_Read` | T0861 | 8 |
| — | Lecture sous une autre forme | Bonne adresse, mais pas une des 3 signatures : autre logiciel | `Unknown_Read_Signature` | T0861 | 8 |
| D08b | Balayage, rafale d'exceptions | La baseline a 3 lectures et aucune exception | `Read_Scan`, `Exception_Scan` | T0861, T0888 | 10 |
| D09 | Diagnostic, identification, code inconnu | Sert à découvrir l'équipement | `Recon_Function` | T0888 | 10 |
| D10 | Écriture par FC21, FC22, FC23 | Écriture déguisée : traitée comme D01 | Comme D01 | T1692.001 | 12 à 15 |
| D11 | Inondation de requêtes | 2 requêtes par seconde en temps normal | `Request_Flood` | T0814 | 11 |
| D12 | Scan TCP, sessions vides | L'IHM garde une seule session ouverte | Aucune : `conn.log` | T0846, T0814 | 10, 11 |
| D13 | Session vers l'API 8443 depuis l'EWS | C'est par là qu'on remplace le programme : à rapprocher d'une intervention prévue | `Engineering_Access` | T0886 | 5 |
| D13 | Connexion vers 8443 depuis une autre machine | Même refusée, elle montre qu'on cherche à administrer l'automate | `Engineering_Access_Unknown_Host` | T0886, T0843 | 13 |
| D13 | Rafale de connexions vers 8443 | Essai de mots de passe ou parcours de l'API | `Engineering_Burst` | T0886 | 10 |
| D14a | Heartbeat figé | L'automate répond, mais son programme n'avance plus | `Heartbeat_Frozen` | T0858, T0816 | 12 |
| D14b | Heartbeat qui recule, hors rebouclage 9999 → 0 | Le programme a redémarré : arrêt, ou programme remplacé | `PLC_Restarted` | T0816, T0843 | 12 |
| D15 | Trame Modbus illisible | Exploit, ou tentative d'aveugler la sonde. L'automate peut accepter une écriture que Zeek ne sait pas lire | `Malformed_Frame` | T0866 | 12 |
| D17 | Pompe qui redémarre trop vite | La cuve met environ deux minutes à se vider puis se remplir. Plus vite, la régulation a changé, même sans écriture Modbus visible | `Pump_Short_Cycling` | T0831 | 12 |
| D18 | Niveau de cuve figé | La cuve se remplit ou se vide toujours. Figé alors que le programme tourne : mesure fausse, ou station bloquée en alarme basse | `Level_Frozen` | T0832 | 12 |

## Ce qui a été corrigé

Le dossier d'origine, avec les seules adresses IP remplacées, a été exécuté sur les mêmes captures : [sorties](preuves/2026-12-23-dossier-origine-defauts.txt).

**Défauts constatés à l'exécution**

1. **Fausse alerte sur le trafic normal.** Les compteurs de scan et d'inondation n'étaient jamais remis à zéro : en mode standalone, Zeek 9.0 n'exécute la fin de fenêtre que si `$epoch_result` est défini. Le polling normal finissait donc par déclencher « 50 requêtes en 5 s », puis la règle ne se déclenchait plus.
2. **FC43 et codes inconnus non détectés.** Le script cherchait `ENCAPSULATED_INTERFACE_TRANSPORT` et `UNKNOWN_FUNCTION` ; Zeek écrit `ENCAP_INTERFACE_TRANSPORT` et `unknown-N`. Les règles comparent maintenant les codes numériques, en liste blanche.
3. **Sonde aveuglée par une trame corrompue.** À la première trame illisible, Zeek abandonne l'analyse Modbus de la connexion : l'écriture suivante passait sans notice. L'analyseur reste désormais actif, et la trame est signalée.
4. **Règles Wazuh refusées au chargement.** La règle 110614 utilisait `frequency` sans `if_matched_sid`, ce qui empêche le manager de charger tout le fichier.
5. **Silence de l'IHM invisible.** Seules les requêtes trop rapprochées étaient vues. Un minuteur détecte maintenant l'absence de requête.
6. **Faux gel du heartbeat.** Cinq lectures rapprochées suffisaient. On mesure à présent une durée de 5 s. Après une coupure des lectures, elle repart de zéro : le 30/12, l'automate redémarré avait été annoncé « figé depuis 5926 s » ([avant et après](preuves/2026-12-30-heartbeat-apres-coupure.txt), trafic synthétique).
7. **Fausse rupture de rythme après un retard.** Après un retard, l'IHM rattrape son échéance et l'intervalle suivant est court : ce cas est toléré.

**Défaut trouvé ensuite, dans mes propres règles**

8. **Rafale coupée en deux.** Le module SumStats de Zeek compte par tranches fixes. Une rafale à cheval sur deux tranches restait sous le seuil : 2 scénarios sur 17 passaient inaperçus. Les comptages utilisent maintenant une fenêtre glissante ([même capture, avant et après](preuves/2026-12-23-regles-fenetre-glissante.txt)).

**Corrections de lecture**

- Adresses alignées sur le lab : IHM 10.50.10.20, automate 10.50.10.10.
- Une écriture donne une notice de zone, au lieu de deux ou trois notices redondantes. Les écritures FC22 et FC23 hors consignes ont aussi leur zone.
- Consignes de référence lues dans le trafic, au lieu de constantes.
- Suivi du rythme par couple maître / automate, au lieu d'une variable globale.
- ATT&CK : T0855 remplacé par T1692.001. T0812 et T0856, révoqués, et T0884 (Connection Proxy), hors sujet, retirés. D06 rattaché à T0848 Rogue Master, D05 à T0846, D13 à T0886.
- Champ `network_direction` absent de `modbus_detailed.log` avec ICSNPP-Modbus 2.0.0 : filtre `jq` réécrit.

## Mis de côté

| Élément | Raison |
|---|---|
| 110619, 110620 (fichiers et journaux de l'automate) | Demandent un agent Wazuh sur ot-plc01, contraire à l'isolation de la cellule |
| D16, règle 110622 (artefacts MITM dans `weird.log`) | Limite connue de la sonde, pas une détection fiable |
| Correspondance avec les guides de l'ANSSI | Exigences à revérifier. Les incidents et IEC 62443 ont été réécrits : [analyse](incidents-et-iec62443.md) |

## Seuils

Mesures : [23 h de trafic normal](preuves/2026-12-24-periodicite-24h.txt), 82 834 intervalles entre deux lectures FC1.

| Seuil | Valeur | Pourquoi |
|---|---|---|
| Requête trop tôt | 50 ms avant l'heure (150 ms auparavant) | L'intervalle le plus court mesuré est de 0,983 s : la limite de 0,950 s laisse une marge. Un logiciel qui remplace l'IHM et lit toutes les 0,93 s [est maintenant vu](preuves/2026-12-24-seuils-periodicite.txt) |
| Silence | 3 s, inchangé | Un saut d'horloge du PC hôte a donné 2,74 s sans requête perdue. Plus bas, il lèverait une fausse alerte |
| Cadence de la pompe (D17) | 90 s entre deux démarrages | Écart le plus court : [121 s sur 23 h de trafic normal](preuves/2026-12-25-rejeu-d17.txt), sans aucune notice. Pendant l'essai, [118 s](preuves/2026-12-25-cadence-pompe.txt) : une consigne modifiée avait avancé un démarrage. Le déclenchement n'est vérifié que sur du trafic synthétique |
| IHM ralentie | 30 intervalles de suite au-dessus de 1,010 s | En 23 h, 10 intervalles dépassent 1,010 s, jamais deux de suite ([rejeu](preuves/2026-12-25-rejeu-angles-morts.txt)). Un saut d'horloge n'allonge qu'un intervalle |
| Niveau figé (D18) | 25 s sans changement | En 23 h, le niveau n'est jamais resté inchangé plus de 1,0 s ([rejeu](preuves/2026-12-25-rejeu-angles-morts.txt)) |
| Rafales, balayages, inondation | Inchangés | Aucune notice en 23 h. [Franchis comme prévu](preuves/2026-12-25-essai-rejeu.txt) pendant l'essai, dont les scénarios visent juste au-dessus du seuil |

## Limites connues

- **Mesures fausses mais plausibles** : un niveau inventé qui bouge normalement passe inaperçu. D18 ne voit qu'un niveau figé.
- **Saut d'horloge du PC hôte** : au-delà de 2 s, il ressemblerait à un silence de l'IHM.
- **Gel de la sonde** : le 30/12 à 11 h 59, la sonde n'a rien horodaté pendant 6,2 s, puis tout d'un coup. L'IHM, elle, lisait l'automate chaque seconde. `Polling_Silence` et `Polling_Too_Early` se sont déclenchées à tort ([relevé](preuves/2026-12-30-score-pauses.txt)). Cause probable : le disque du PC, saturé au moment d'une mise à jour de Windows. Le seuil de 3 s ne change pas : l'augmenter cacherait un vrai arrêt. En pratique, ces deux alertes à la même seconde invitent à vérifier le journal de l'IHM.

- **Contenu de 8443 illisible** : la sonde voit la session TLS, pas l'envoi d'un programme.
- **IHM usurpée** : D06 ne voit rien si l'attaquant prend l'adresse de l'IHM. D01, D02 et D08 restent actives.
- **IHM absente dès le départ** : la règle de silence a besoin d'avoir vu au moins une requête FC1.
- **Remplacement d'une consigne par l'API 8443** : aucune requête Modbus, donc aucune notice d'écriture. D17 le voit si la pompe s'emballe, pas si la modification est plus discrète.
- **D12** : il faut transmettre `conn.log` à Wazuh en plus de `notice.log`. Les deux règles [se déclenchent sur les connexions du vrai essai](preuves/2026-12-25-wazuh-d12-conn-reel.txt), dans un Wazuh en conteneur.

## Contrôler la baseline avec `jq`

Dans le répertoire des journaux Zeek, en JSON. Filtres exécutés sur les journaux d'une cellule simulée.

```bash
# Un seul couple IHM / automate, une seule unit
jq -r '[."id.orig_h", ."id.resp_h", .unit] | @tsv' modbus.log | sort | uniq -c

# FC1 et FC3 uniquement
jq -r 'select(.pdu_type=="REQ") | .func' modbus.log | sort | uniq -c

# Les trois signatures, adresse et quantité (ICSNPP)
jq -r '[.unit, .func, .address, .quantity] | @tsv' modbus_detailed.log | sort | uniq -c
```

## Reste à valider

1. Les autres écarts en direct : seul `ecriture-coil` a été joué, et une vraie panne a déclenché `Polling_Silence` et `PLC_Restarted`. D17, D18 et `Polling_Too_Slow` sont [en service](preuves/2026-12-25-score-en-service.txt) mais n'ont encore rien signalé. Il reste sept notices qu'`ot-test01` ne peut pas provoquer ([scénarios](../tests/scenarios/README.md)).
2. Heartbeat : que répond OpenPLC v4 sur Modbus quand le programme est arrêté ?
3. Nombre de connexions 8443 ouvertes par l'Editor pendant une intervention normale. Le seuil de `Engineering_Burst`, 20 en 60 s, est provisoire : si l'Editor en ouvre davantage, il faudra le relever.
4. Règles Wazuh sur le manager du lab, puis une seule alerte TheHive par écriture.

## Lancer les tests

```bash
python3 -m unittest tests/test_zeek_detect.py -v   # Zeek ou Docker requis
python3 -m unittest tests/test_wazuh_rules.py -v
```
