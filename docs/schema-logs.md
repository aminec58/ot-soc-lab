# Schéma des journaux de la sonde

Noms de champs **relevés dans de vrais journaux**, pas dans un tutoriel : ils ont changé selon les versions. Versions : Zeek 9.0.2, ICSNPP-Modbus 2.0.0.

- **Trafic normal** : journaux de la sonde soc-zeek01 ([extraits](preuves/2026-12-23-sonde-trafic-modbus.txt)).
- **Écarts** (écriture, exception, code inconnu) : captures synthétiques ([extraits](preuves/2026-12-23-champs-icsnpp.txt)). À confirmer sur le vrai automate.

## Quel journal pour quelle question

| Journal | Une ligne par | Répond à |
|---|---|---|
| `modbus.log` | message, requête **et** réponse | Qui parle, avec quel code fonction, à quel rythme |
| `modbus_detailed.log` (ICSNPP) | échange, requête et réponse réunies | Quelle adresse, quelle quantité, quelles valeurs |
| `known_modbus.log` | équipement découvert | Un nouveau maître ou esclave est-il apparu |
| `conn.log` | connexion, à sa fermeture | Scans, refus, sessions sans échange |
| `notice.log` | alerte d'une règle | Quel écart a été détecté |

Aucun de ces journaux n'est réservé au lab : dans `notice.log`, seules les notices dont `note` commence par `OTModbus::` viennent de nos règles.

## Champs communs

| Champ | Sens |
|---|---|
| `ts` | Heure en secondes depuis 1970, UTC |
| `uid` | Identifiant de la connexion, le même dans tous les journaux : c'est la clé pour les croiser |
| `id.orig_h`, `id.orig_p` | Client : adresse et port |
| `id.resp_h`, `id.resp_p` | Serveur : adresse et port |

Le point fait partie du nom. Avec `jq`, il faut des guillemets : `."id.orig_h"`.

## `modbus.log`

| Champ | Sens | Exemple |
|---|---|---|
| `tid` | Identifiant de transaction, commun à la requête et à sa réponse | `1` |
| `unit` | Unit ID | `1` |
| `func` | Nom du code fonction | `READ_COILS` |
| `pdu_type` | `REQ` ou `RESP` | `REQ` |
| `exception` | Raison du refus, présent seulement en cas d'exception | `GATEWAY_TARGET_DEVICE_FAILED_TO_RESPOND` |

- Une exception ajoute `_EXCEPTION` au nom de la fonction : `READ_HOLDING_REGISTERS_EXCEPTION`.
- Un code inconnu s'écrit `unknown-N` : `unknown-100`. Son refus porte le code augmenté de 128, sans suffixe : `unknown-228`. FC43 s'écrit `ENCAP_INTERFACE_TRANSPORT`.
- **Ni adresse, ni valeur** : ce journal seul ne distingue pas une lecture normale d'un balayage.

## `modbus_detailed.log`

| Champ | Sens | Présent |
|---|---|---|
| `tid`, `unit`, `func` | Comme dans `modbus.log` | Toujours |
| `address` | Première adresse | Lectures et écritures simples ; pas pour FC8, FC23, FC43 ni un code inconnu |
| `quantity` | Nombre de coils ou de registres | Comme `address`, sauf FC22 |
| `request_values` | Valeurs écrites | FC5, FC6, FC15, FC16 |
| `response_values` | Valeurs lues, ou confirmées après écriture | Lectures, FC5, FC6 |
| `matched` | `true` si la requête et la réponse ont été réunies | Toujours, sauf pour un refus dont la requête n'a pas été vue |
| `exception_code` | Raison du refus | En cas d'exception |
| `response_data` | Bits de remplissage d'une réponse FC1 (4 coils sur 8 bits) | FC1 |
| `request_subfunction_code`, `request_data` | Sous-fonction et données de diagnostic | FC8 |
| `mei_type` | Type d'identification demandé | FC43 |
| `modbus_detailed_link_id` | Lien vers un journal annexe | FC22, FC23, FC43 |

Pièges à connaître avant d'écrire une règle :

- **Pas de `network_direction` ni de `pdu_type`** : un échange tient sur une seule ligne. Un filtre sur la direction ne renvoie rien.
- **Le même refus a deux noms de champ** : `exception` dans `modbus.log`, `exception_code` ici.
- **Une requête peut apparaître plusieurs fois.** À la fin de chaque connexion, ICSNPP écrit avec `matched=false` toutes les requêtes encore sans réponse, y compris celles des autres connexions ([exemple](preuves/2026-12-24-icsnpp-lignes-repetees.txt)). Compter une fois chaque trio `uid`, `tid`, `ts`. Ne pas jeter toutes les lignes `matched=false` : on perdrait une écriture restée sans réponse.
- **FC22 et FC23 n'ont pas leurs valeurs ici.** Elles sont dans `modbus_mask_write_register.log` et `modbus_read_write_multiple_registers.log`. Une recherche d'écriture sur `request_values` seul les manquerait.
- **Les journaux annexes ajoutent `source_h` et `destination_h`**, en plus de `id.orig_h`. Sur une réponse, la source est l'automate : pour désigner le client, garder `id.orig_h`.

## `known_modbus.log`

| Champ | Valeurs attendues |
|---|---|
| `host` | `10.50.10.20` et `10.50.10.10`, rien d'autre |
| `device_type` | `Known::MODBUS_MASTER` pour l'IHM, `Known::MODBUS_SLAVE` pour l'automate |

## `notice.log`

| Champ | Sens |
|---|---|
| `note` | Type de l'alerte, par exemple `OTModbus::Write_Setpoint` |
| `msg` | Phrase lisible : source, cible, adresse, valeur, zone |
| `sub` | Techniques ATT&CK, séparées par une virgule |
| `src`, `dst` | Source et destination |
| `uid`, `id.*` | Présents si la notice porte sur une connexion ; absents des comptages (rafale, balayage) et de `Polling_Silence` |

Un exemple réel par type d'alerte : [siem/wazuh/samples/notice.jsonl](../siem/wazuh/samples/notice.jsonl).

Avec la configuration par défaut de Zeek, `CaptureLoss::Too_Little_Traffic` peut aussi apparaître : le segment OT est trop calme pour mesurer un taux de perte. Ce n'est pas un écart.

## Rejouer une capture

[`scripts/replay.sh`](../scripts/README.md#rejouer-une-capture--replaysh) produit ces journaux à partir d'une capture et en affiche le résumé.
