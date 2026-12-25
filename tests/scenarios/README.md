# Scénarios de test

`run.py` provoque un écart à la fois depuis `ot-test01`, puis compare ce que Zeek a signalé à ce qui était attendu. Python 3 seul suffit : la cellule OT n'a pas Internet.

> **État.** Joués sur le vrai lab le 25/12/2026 : [17 scénarios, 0 écart avec l'attendu](../../docs/preuves/2026-12-25-essai-rejeu.txt), consignes rétablies et IHM jamais interrompue ([déroulé](../../docs/preuves/2026-12-25-essai-lancement.txt)).
>
> Ces 17 résultats viennent du **rejeu de la capture**. En direct, un seul scénario a été joué, `ecriture-coil` : [alerte écrite 0,35 s après l'écriture](../../docs/preuves/2026-12-25-alerte-en-direct.txt).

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

## La VM ot-test01

Alpine Linux 3.25.1 et Python 3, sur 256 Mo de mémoire : le script n'a besoin de rien d'autre, là où Ubuntu Server prendrait 1 Go. [Installation](../../docs/preuves/2026-12-25-ot-test01-installation.txt), [isolement](../../docs/preuves/2026-12-25-ot-test01-isolement.txt).

- **Installée hors de la cellule OT**, avec une carte NAT seule, remplacée ensuite par VMnet10. Elle n'a jamais relié Internet à l'automate.
- **Sans passerelle ni DNS** : elle atteint 10.50.10.10, pas Internet. Accès par clé SSH seulement, aucun mot de passe valable.
- **Éteinte en dehors des essais.** Un snapshot « propre », pris VM éteinte, permet de repartir de zéro.

Avant un essai :

1. Vérifier que le PC est branché et qu'il reste au moins 600 Mo de mémoire. Un PC à court de mémoire ralentit l'automate et fausse l'essai.
2. Allumer la VM et attendre 5 minutes : son horloge a 0,7 s de retard au démarrage, 42 ms après 6 minutes.
3. Vérifier que l'IHM lit toujours l'automate.

Après l'essai : `ssh labadmin@10.50.10.66 doas poweroff`. L'arrêt par `vmrun stop … soft` ne fonctionne pas sur cette VM.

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
- **`connexions-coupees` et `sessions-vides` ne lèvent aucune notice Zeek.** `run.py verifier` lit leur trace dans `conn.log`. L'alerte vient de Wazuh (D12), [essayée en conteneur sur ces connexions](../../docs/preuves/2026-12-25-wazuh-d12-conn-reel.txt).

Huit types de notice ne viennent pas de `ot-test01` : silence, avance et retard de l'IHM, niveau figé, heartbeat figé, redémarrage de l'automate, cadence de la pompe, session d'ingénierie. `run.py lister` donne la manipulation à faire. `Engineering_Burst` n'a pas encore de scénario : son seuil est provisoire.

`automate_factice.py`, dans `tests/`, répond en Modbus sans matériel. Ce n'est pas OpenPLC : ce que l'automate accepte vraiment est dans la [carte Modbus](../../docs/carte-modbus.md#ce-que-lautomate-accepte).
