# Carte Modbus — ot-plc01

Mapping par défaut d'OpenPLC (identique v3/v4), unit ID 1.

| Type | Adresse | Variable | Contenu | Écriture |
|---|---|---|---|---|
| Coil (FC1) | 0 | %QX0.0 pompe_p101 | Pompe en marche | Écrasée au cycle suivant |
| Coil (FC1) | 1 | %QX0.1 vanne_xv101 | Vanne de sortie ouverte | Écrasée au cycle suivant |
| Coil (FC1) | 2 | %QX0.2 alarme_hh | Niveau très haut | Écrasée au cycle suivant |
| Coil (FC1) | 3 | %QX0.3 alarme_ll | Niveau très bas | Écrasée au cycle suivant |
| HR (FC3) | 0 | %QW0 niveau_lt101 | Niveau 0..1000 (‰) | Écrasée au cycle suivant |
| HR (FC3) | 1 | %QW1 debit_sortie | Débit sortie (0,1 %/s) | Écrasée au cycle suivant |
| HR (FC3) | 2 | %QW2 nb_demarrages | Démarrages pompe (0..9999) | Écrasée au cycle suivant |
| HR (FC3) | 3 | %QW3 etat_station | 1 remplissage, 2 vidange, 3 HH, 4 LL | Écrasée au cycle suivant |
| HR (FC3) | 4 | %QW4 heartbeat | +1/s (0..9999) | Écrasée au cycle suivant |
| HR (FC3) | 1024 | %MW0 sp_bas | Démarrage pompe (300) | **Prise en compte** |
| HR (FC3) | 1025 | %MW1 sp_haut | Arrêt pompe (800) | **Prise en compte** |
| HR (FC3) | 1026 | %MW2 sp_tb | Très bas LL (100) | **Prise en compte** |
| HR (FC3) | 1027 | %MW3 sp_th | Très haut HH (950) | **Prise en compte** |

- Le runtime v4 ne sert que l'unit 1 : toute autre valeur reçoit l'exception 0x0B (Gateway Target Device Failed to Respond).
- Sous Editor v4, fixer `%QW` à 1024, `%MW` à 4 et `%QX` à 8 dans la configuration du serveur Modbus. Les segments se suivent : c'est la taille de `%QW` qui place `%MW0` à l'adresse 1024.
- Plages servies : coils 0–7, HR 0–1027. Les HR 5–1023 sont exposés mais inutilisés par la station : l'IHM ne les lit jamais, une lecture y signale une énumération.

## Ce que l'automate accepte

Réponses d'OpenPLC v4 à `ot-test01`, une machine inconnue, [le 25/12/2026](preuves/2026-12-25-essai-rejeu.txt) :

| Requête | Réponse |
|---|---|
| Écriture d'une consigne, d'un coil ou du HR 100, qui ne sert à rien | Acceptée |
| FC22, FC23 (écritures moins courantes), FC43, FC8 | Acceptées |
| Lecture des HR 100 à 199 | Acceptée |
| FC2, FC4, ou adresse 5000 | Exception 0x02 |
| Unit ID 2, 3 ou 4 | Exception 0x0B |

L'automate ne filtre ni la machine ni la fonction : **seule la détection signale une écriture**.

## Conséquences pour la détection

- **Coils 0–3 et HR 0–4** : sorties réécrites à chaque cycle de 100 ms. Une écriture n'a pas d'effet durable, mais reste anormale (station en lecture seule) : test, erreur de configuration ou reconnaissance.
- **HR 1024–1027** : consignes réellement prises en compte par la commande. Une écriture change le comportement de la station : criticité la plus haute. Vérifié sur le lab : `sp_bas` à 850 pendant une seconde [démarre la pompe au niveau 334](preuves/2026-12-25-consigne-effet-pompe.txt), au lieu de 300, et elle reste en marche une fois la consigne rétablie.
- **Unit ID ≠ 1** : réponse d'exception 0x0B, signature typique d'une énumération.
