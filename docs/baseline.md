# Baseline Modbus

Trafic de référence produit par l'IHM (`hmi/hmi_poller.py`, 10.50.10.20) vers l'automate (10.50.10.10:502), mesuré sur banc. Les règles du jalon 3 sont paramétrées par ces valeurs.

## Signatures attendues

| Unit | FC | Adresse | Quantité | Période | Objet |
|---|---|---|---|---|---|
| 1 | 1 — Read Coils | 0 | 4 | 1 s | pompe, vanne, alarmes HH/LL |
| 1 | 3 — Read Holding Registers | 0 | 5 | 1 s | niveau, débit, démarrages, état, heartbeat |
| 1 | 3 — Read Holding Registers | 1024 | 4 | 10 s | consignes |

- 1 session TCP persistante HMI → PLC:502, transaction ID +1 par requête.
- Intervalle entre requêtes FC1 : 1,000 s, écart-type ≈ 0,2 ms sur le banc local (attendre plus de gigue en VM).
- Aucune écriture, aucun FC autre que 1 et 3, aucune exception.

## Vérifications faites

- `station_pompage.st` compile sous STruC++ 0.7.0 (compilateur d'Editor v4) et MatIEC/iec2c (v3) ; le C généré compile avec les en-têtes OpenPLC.
- 8 tests unitaires STruC++ passent (hystérésis, sécurités HH/LL, bascule de demande, intégration 10 min, écriture FC5 écrasée, consignes altérées). Un test de mutation (sp_haut 900) fait bien échouer l'intégration.
- `hmi_poller.py` testé avec pymodbus 3.16.2 contre un serveur pymodbus 3.11.2 (version du plugin Modbus du runtime v4) reproduisant la carte et le comportement unit ID : lecture, CSV, reconnexion avec backoff (1, 2, 4 s), arrêt propre SIGTERM. Capture tshark conforme à la baseline ci-dessus.

## Reste à valider

- Exécution sur le runtime v4 réel.
- Capture côté VMware (sonde en promiscuité sur VMnet10) : 24 h de trafic réel à confronter à ces valeurs, notamment la gigue du polling en VM.
