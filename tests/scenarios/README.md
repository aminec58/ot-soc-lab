# Scénarios de test

`run.py` provoque un écart à la fois depuis `ot-test01`, puis compare ce que Zeek a signalé à ce qui était attendu. Python 3 seul suffit : la cellule OT n'a pas Internet.

> **État.** Essayé en entier dans une cellule simulée ([sorties](../../docs/preuves/2026-12-23-scenarios-cellule-simulee.txt)). Pas encore joué sur le vrai lab : `ot-test01` n'est pas installée.

```bash
python3 run.py lister                                # scénarios et notices attendues
python3 run.py lancer --journal essai.jsonl          # tout jouer, environ 20 minutes
python3 run.py lancer balayage-unit --journal u.jsonl
python3 run.py verifier essai.jsonl notice.log conn.log
```

| Code retour | Sens |
|---|---|
| 0 | Tout est conforme à l'attendu |
| 1 | Écart non détecté, notice imprévue ou scénario en échec |
| 2 | Lancement impossible, annulé, ou journal déjà existant |
| 3 | Consignes non rétablies : lancer `run.py retablir` |

## Installer ot-test01 sans manquer de mémoire

Prévu, pas encore fait. Le script n'a besoin que de Python 3 : Alpine Linux suffit, là où Ubuntu Server prendrait 1 Go.

| Étape | Mémoire de la VM |
|---|---|
| Installer Alpine et `python3`, avec une carte NAT temporaire | 512 Mo ([320 Mo exigés](https://wiki.alpinelinux.org/wiki/Requirements)) |
| Retirer la carte NAT, garder VMnet10 seul, adresse 10.50.10.66/24, sans passerelle | 256 Mo ([128 Mo exigés](https://wiki.alpinelinux.org/wiki/Requirements)) |
| Allumer la VM pour l'essai, l'éteindre ensuite | 256 Mo pendant 20 minutes |

Le PC garde environ 1 Go libre. Avant d'allumer la VM, vérifier qu'il en reste au moins 600 Mo. Un PC à court de mémoire ralentit l'automate et fausse l'essai.

## Garde-fous

- Cible 10.50.10.10 et source 10.50.10.66 fixées dans le code, sans option. Ailleurs que sur `ot-test01`, le script s'arrête avant d'envoyer quoi que ce soit.
- Confirmation demandée avant de lancer.
- Consignes lues avant chaque écriture, remises ensuite, même en cas d'erreur, puis relues.
- Trafic minimal : juste au-dessus du seuil de la règle visée.
- **Ne jamais lancer pendant une capture de baseline.** Prendre un snapshot de l'automate avant le premier essai.

## Pourquoi c'est fait ainsi

- **65 s entre deux scénarios.** Les règles comptent sur 60 s au plus : sans pause, un scénario ferait franchir le seuil d'un autre.
- **Les notices imprévues comptent comme un écart.** Une règle qui se déclenche sur le mauvais comportement trompe l'analyste.
- **Journal par requête** (heure, port source, transaction, contenu, réponse) : il permet de retrouver chaque requête dans `modbus.log`, puis d'étiqueter les données pour le jalon 4.
- **`Unauthorized_Master` est vérifiée sur tout l'essai** : `ot-test01` la provoque à chaque échange, mais elle est limitée à une notice toutes les 5 minutes.

Cinq types de notice ne peuvent pas venir de `ot-test01` : silence et rythme de l'IHM, heartbeat figé, redémarrage de l'automate, session d'ingénierie. `run.py lister` donne la manipulation à faire. `Engineering_Burst` n'a pas encore de scénario : son seuil est provisoire.

`automate_factice.py`, dans `tests/`, répond en Modbus sans matériel. Ce n'est pas OpenPLC : ses refus sont des hypothèses.
