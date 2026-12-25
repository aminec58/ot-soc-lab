# Baseline Modbus

Trafic de référence produit par l'IHM (`hmi/hmi_poller.py`, 10.50.10.20) vers l'automate (10.50.10.10:502), mesuré sur banc puis sur le runtime réel. Les règles du jalon 3 seront paramétrées par ces valeurs.

## Signatures attendues

| Unit | FC | Adresse | Quantité | Période | Objet |
|---|---|---|---|---|---|
| 1 | 1 — Read Coils | 0 | 4 | 1 s | pompe, vanne, alarmes HH/LL |
| 1 | 3 — Read Holding Registers | 0 | 5 | 1 s | niveau, débit, démarrages, état, heartbeat |
| 1 | 3 — Read Holding Registers | 1024 | 4 | 10 s | consignes |

- 1 session TCP persistante HMI → PLC:502, transaction ID +1 par requête.
- Intervalle entre requêtes FC1 : 1,000 s, écart-type ≈ 0,2 ms sur le banc local et 1,42 ms entre les VMs (600 cycles).
- Aucune écriture, aucun FC autre que 1 et 3, aucune exception.

## Vérifications sur banc, avant déploiement

- `station_pompage.st` compile sous STruC++ 0.7.0 (compilateur d'Editor v4) et MatIEC/iec2c (v3) ; le C généré compile avec les en-têtes OpenPLC.
- 8 tests unitaires STruC++ passent (hystérésis, sécurités HH/LL, bascule de demande, intégration 10 min, écriture FC5 écrasée, consignes altérées). Un test de mutation (sp_haut 900) fait bien échouer l'intégration.
- `hmi_poller.py` testé avec pymodbus 3.16.2 contre un serveur pymodbus 3.11.2 (version du plugin Modbus du runtime v4) reproduisant la carte et le comportement unit ID : lecture, CSV, reconnexion avec backoff (1, 2, 4 s), arrêt propre SIGTERM. Capture tshark conforme à la baseline ci-dessus.

## Mesure sur le runtime réel (23/12/2026)

OpenPLC Runtime 4.4.1 sur ot-plc01, `hmi_poller.py` sur ot-hmi01, 60 cycles capturés par `tcpdump` sur la carte VMnet10 de l'IHM.

| Unit | FC | Adresse | Quantité | Requêtes | Intervalle moyen | Écart-type | Min–max |
|---|---|---|---|---|---|---|---|
| 1 | 1 | 0 | 4 | 60 | 1,0000 s | 0,93 ms | 0,996–1,003 s |
| 1 | 3 | 0 | 5 | 60 | 1,0000 s | 1,87 ms | 0,991–1,009 s |
| 1 | 3 | 1024 | 4 | 6 | 9,9992 s | 1,21 ms | 9,997–10,000 s |

- 126 requêtes, 126 réponses, une seule session TCP, transaction ID +1 par requête.
- Aucune écriture, aucune exception, aucune retransmission.
- Temps de réponse de l'automate : médiane 1,42 ms, maximum 3,94 ms.
- Consignes lues : 300 / 800 / 100 / 950, constantes ; heartbeat sans saut.

Seconde mesure le même jour, sur 600 cycles (10 min), VMs déplacées sur le SSD interne :

- Intervalle FC1 : 1,0000 s en moyenne, écart-type 1,42 ms, maximum 1,009 s.
- Une session TCP, FC1 et FC3 seulement, aucune écriture, exception ni retransmission.
- Temps de réponse de l'automate : médiane 2,7 ms, maximum 208 ms.
- Niveau de cuve entre 30,1 et 80,0 % : cycle normal entre les consignes 300 et 800 ‰. Heartbeat à +1/s sans saut.
- Aucun dépassement de cycle, aucune écriture bloquée côté VMware.

Test hors capture : une lecture FC3 sur l'unit 2 reçoit bien l'exception 0x0B (`02 83 0b`).

Extrait de la sortie de l'IHM (vidange, pompe à l'arrêt) :

```text
2026-12-23 09:03:42,223 DEBUG niveau= 56.8% pompe=0 vanne=1 HH=0 LL=0 etat=2 hb=446 sp=300/800/100/950 rtt=3.8ms
2026-12-23 09:03:43,224 DEBUG niveau= 55.9% pompe=0 vanne=1 HH=0 LL=0 etat=2 hb=447 sp=300/800/100/950 rtt=3.9ms
2026-12-23 09:03:44,223 DEBUG niveau= 55.0% pompe=0 vanne=1 HH=0 LL=0 etat=2 hb=448 sp=300/800/100/950 rtt=3.7ms
```

Un premier essai a été écarté : ot-hmi01 s'est figée environ 50 s, au moment où VMware signalait des écritures bloquées jusqu'à 49 s sur le SSD USB qui portait alors les VMs. Un gel de VM a la même signature qu'une rupture de périodicité : vérifier `vmware.log` avant de conclure à une anomalie réseau.

## Mesure par la sonde Zeek (23/12/2026)

Dix minutes vues par `soc-zeek01`, en promiscuité sur VMnet10, de 11:07:37 à 11:17:37 :

| Fonction | Adresse | Quantité | Requêtes |
|---|---|---|---|
| FC1 `READ_COILS` | 0 | 4 | 599 |
| FC3 `READ_HOLDING_REGISTERS` | 0 | 5 | 599 |
| FC3 `READ_HOLDING_REGISTERS` | 1024 | 4 | 60 |

- Les trois signatures attendues, rien d'autre : aucune écriture, aucune exception, une seule session TCP.
- 0 paquet perdu par Zeek (`pkts_dropped`), 0 paquet émis par la sonde.
- Intervalle FC1 : 1,0005 s en moyenne, écart-type 5,01 ms, maximum 1,017 s.
- `known_modbus.log` reconnaît 10.50.10.20 comme maître et 10.50.10.10 comme esclave.

**Écart-type plus grand que sur l'IHM (5,01 ms contre 1,42 ms).** Les deux mesures ne portent pas sur les mêmes dix minutes, et la cause n'est pas établie. Les seuils de périodicité se règlent sur les mesures de la sonde, puisque c'est elle qui applique les règles.

![Lignes de modbus.log et conn.log lues sur la sonde](images/sonde-modbus-conn.png)

Preuves : [trafic vu par la sonde](preuves/2026-12-23-sonde-trafic-modbus.txt), [taux de perte](preuves/2026-12-23-sonde-capture-loss.txt) (mesure de 3 h 40 qui contient la fenêtre).

## Mesure sur 23 heures (23 et 24/12/2026)

Du 23/12 à 19:00:18 au 24/12 à 18:00:55, vu par `soc-zeek01`. La capture visait 24 h ; le PC s'est mis en veille avant la fin.

| Lecture | Requêtes | Moyenne | Écart-type | Minimum | p99,9 | p99,99 | Maximum |
|---|---|---|---|---|---|---|---|
| FC1, adresse 0 | 82 835 | 1,0000 s | 6,07 ms | 0,983 s | 1,0019 s | 1,0104 s | 2,742 s |
| FC3, adresse 0 | 82 835 | 1,0000 s | 6,10 ms | 0,973 s | 1,0035 s | 1,0111 s | 2,742 s |
| FC3, adresse 1024 | 8 283 | 10,0002 s | 19,15 ms | 9,980 s | 10,0063 s | 11,740 s | 11,740 s |

- 173 953 requêtes, autant de réponses, une seule session TCP, un seul maître. Aucune écriture, aucune exception.
- **Le maximum est un saut d'horloge, pas un retard.** Le 23/12 à 21:23:52, la sonde voit 2,742 s entre deux lectures FC1. L'horloge propre à l'IHM (option TCP *timestamp*) n'en compte que 1,001, et aucun numéro de requête ne manque.
- Hors ce saut, une lecture FC1 ne s'écarte jamais de plus de 17,3 ms de sa période.
- `check_baseline.py` rend donc le code 1 : il signale ce saut, et rien d'autre avec `--duree-min 23`.

**Conséquence pour les règles.** La tolérance passe de 150 à 50 ms, près de 3 fois le plus grand écart mesuré ([essai](preuves/2026-12-24-seuils-periodicite.txt)). Le seuil de silence ne doit pas descendre sous 3 s, car un saut d'horloge de l'hôte a déjà atteint 2,74 s.

**Trafic hors Modbus.** 5 934 paquets, tous émis par le PC Windows (10.50.10.1) : découverte réseau (WS-Discovery, mDNS, LLMNR) et gestion multicast. Aucune autre machine.

Preuves : [contrôle de la baseline](preuves/2026-12-24-check-baseline-24h.txt), [périodicité](preuves/2026-12-24-periodicite-24h.txt), [trafic hors Modbus](preuves/2026-12-24-capture-24h-fin.txt).

## Le trafic normal dans les journaux de la sonde

Extraits réels de soc-zeek01, 23/12/2026. Ce sont les seules formes attendues : une ligne différente est un écart.

`modbus.log` : une ligne par requête, une par réponse, avec le même `tid`.

```json
{"ts":1798020433.802849,"uid":"CYzzJ83zFXpf7BaLi9","id.orig_h":"10.50.10.20","id.orig_p":33488,"id.resp_h":"10.50.10.10","id.resp_p":502,"tid":1,"unit":1,"func":"READ_COILS","pdu_type":"REQ"}
{"ts":1798020433.805189,"uid":"CYzzJ83zFXpf7BaLi9","id.orig_h":"10.50.10.20","id.orig_p":33488,"id.resp_h":"10.50.10.10","id.resp_p":502,"tid":1,"unit":1,"func":"READ_COILS","pdu_type":"RESP"}
```

`modbus_detailed.log` : l'échange complet. Ici, niveau 39,0 %, état 2 (vidange), heartbeat 27.

```json
{"ts":1798020433.806015,"uid":"CYzzJ83zFXpf7BaLi9","id.orig_h":"10.50.10.20","id.orig_p":33488,"id.resp_h":"10.50.10.10","id.resp_p":502,"tid":2,"unit":1,"func":"READ_HOLDING_REGISTERS","address":0,"quantity":5,"response_values":[390,4,0,2,27],"matched":true}
```

`known_modbus.log` : un maître et un esclave. Une troisième ligne signale un équipement nouveau.

```json
{"ts":1798020433.802849,"host":"10.50.10.20","device_type":"Known::MODBUS_MASTER"}
{"ts":1798020433.802849,"host":"10.50.10.10","device_type":"Known::MODBUS_SLAVE"}
```

Preuve : [journaux de la sonde](preuves/2026-12-23-sonde-trafic-modbus.txt). Sens de chaque champ : [schéma des journaux](schema-logs.md).

## Coupure et reprise (23/12/2026)

Automate arrêté proprement pendant 2 minutes, IHM en marche. Aucune intervention manuelle.

| Heure (IHM) | Événement |
|---|---|
| 14:54:47 | Dernière lecture réussie |
| 14:54:49 | Connexion refusée, puis essais espacés de 2, 4, 8, 16 et 30 s |
| 14:57:28 | Automate de nouveau `RUNNING` |
| 14:57:33 | Première lecture réussie, sur une nouvelle session TCP |

Ce que voit la sonde :

- `modbus.log` : un trou de 164,8 s entre deux lectures FC1.
- `conn.log` : la session se ferme (`SF`), une connexion est refusée (`REJ`), puis quatre restent sans réponse (`S0`).
- Aucune tentative dans `conn.log` entre 14:55:27 et le retour, alors que l'IHM continue d'essayer. Cause probable, non vérifiée : l'IHM ne résout plus l'adresse MAC de l'automate, donc n'envoie plus de paquet TCP.

**Conséquence pour la règle de périodicité** : surveiller l'absence de lectures FC1, pas seulement les connexions ratées. Sinon, une panne longue devient invisible.

Un redémarrage de l'IHM seule laisse un trou de 28,7 s, avec reprise automatique. En revanche, après une mise en veille du PC hôte, le programme de l'automate est resté arrêté (`ERROR`) jusqu'au redémarrage de la VM : ce cas a été observé, sans sortie conservée.

![Trou dans modbus.log et connexions ratées, vus par la sonde](images/sonde-reprise-coupure.png)

![Journal de l'IHM pendant la coupure](images/ihm-reprise-coupure.png)

Preuve : [journaux de l'IHM, de l'automate et de la sonde](preuves/2026-12-23-reprise-apres-coupure.txt). L'horloge de la sonde avait environ 1,2 s d'avance.

## Reste à valider

- 24 h pleines : 23 h mesurées. Une journée entière couvrirait aussi le créneau de 18 h à 19 h.
