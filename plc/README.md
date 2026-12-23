# Automate — station de pompage STP-01

Programme IEC 61131-3 en Structured Text pour **OpenPLC Runtime v4**, compilé par OpenPLC Editor v4 (STruC++). Le même fichier compile sous MatIEC pour OpenPLC v3.

## Logique

| Bloc | Rôle |
|---|---|
| `FB_SimCuve` | Modèle procédé : cuve remplie par la pompe (1,2 %/s) et vidée par la vanne de sortie ; la demande alterne creuse (0,4 %/s) et pointe (0,9 %/s) toutes les 60 s. |
| `FB_CommandeCuve` | Pompe P-101 en hystérésis (démarrage 300 ‰, arrêt 800 ‰) ; sécurité HH à 950 ‰ (pompe forcée à l'arrêt) et LL à 100 ‰ (vanne fermée, réouverture à LL + 5 %). |
| `station_pompage` | Relie procédé et commande, compteur de vie +1/s, réécrit toute l'image des sorties à chaque cycle de 100 ms. |

Les consignes `%MW0`–`%MW3` ne sont pas bornées, volontairement : les scénarios d'écriture du jalon 3 doivent avoir un effet observable sur le procédé. Adresses exposées : [docs/carte-modbus.md](../docs/carte-modbus.md).

## Compiler et téléverser (Editor v4)

1. Coller le code ST dans le projet, **sans** le bloc `CONFIGURATION` final (réservé à v3 et à STruC++ en ligne de commande).
2. Dans `Res0`, créer une tâche cyclique de **100 ms** (la constante `CYCLE_S` du modèle en dépend) et une instance de `station_pompage`.
3. Dans **Servers > ModbusServer**, activer le serveur sur le port 502 et fixer trois tailles dans **Buffer Mapping** :

   | Segment | Valeur | Raison |
   |---|---|---|
   | `%QW` | 1024 | Place `%MW0` à l'adresse 1024 : les segments se suivent. |
   | `%MW` | 4 | Expose les 4 consignes, rien de plus. |
   | `%QX` | 8 | Expose les 4 coils (un octet). |

   Un segment laissé vide fait échouer la compilation sous l'Editor 4.4.1 (`located variables have no producer`).

   ![Configuration du serveur Modbus dans OpenPLC Editor](../docs/images/editor-serveur-modbus.png)
4. Compiler, puis téléverser sur le runtime (`https://10.50.10.10:8443`). L'état attendu est `PLC: RUNNING`. Le runtime recharge et relance seul le programme au redémarrage de la VM.

   ![Automate en marche, vu depuis OpenPLC Editor](../docs/images/editor-automate-running.png)

**Ressources de l'hôte.** Un cycle bloqué plus d'une seconde arrête le programme (watchdog du runtime, état `ERROR`). C'est arrivé une fois, avec environ 1 Go de RAM libre et les VMs sur un SSD USB ; le blocage ne s'est pas reproduit sur 10 min après passage sur un disque interne. Cause très probable : le SSD USB.

Sous OpenPLC v3 (fin de vie), le fichier complet, bloc `CONFIGURATION` compris, se téléverse tel quel par l'interface web.

## Tests unitaires

```bash
strucpp plc/station_pompage.st --test plc/tests/test_station_pompage.st
```

8 tests, sans automate : hystérésis, sécurités HH/LL, bascule de la demande, intégration sur 10 min, écriture FC5 écrasée au cycle suivant, consignes altérées par FC6.

La CI GitHub Actions rejoue ces tests à chaque pull request, avec STruC++ 0.7.0.
