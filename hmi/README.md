# IHM de référence — hmi_poller.py

Seul maître Modbus/TCP autorisé de la cellule. Il produit le trafic de référence sur lequel seront réglées les règles Zeek : tout écart à ce comportement devient un signal de détection.

- **Lecture seule** : FC1 et FC3 uniquement, aucune écriture n'est jamais émise.
- **Une session TCP persistante**, transaction ID +1 par requête.
- **Deux classes de polling** : 1 s pour les états et mesures (coils 0–3, HR 0–4), 10 s pour les consignes (HR 1024–1027).
- **Période stable** : échéances calées sur une horloge monotone, sans dérive ni rafale de rattrapage.
- **Robuste** : reconnexion avec backoff (1, 2, 4… 30 s), arrêt propre sur SIGINT/SIGTERM.
- **Vérité terrain** : journal CSV optionnel des valeurs lues, à corréler avec les logs Zeek.

Comportement mesuré sur le lab (600 cycles) : intervalle moyen de 1,0000 s, écart-type 1,42 ms, une seule session TCP. Détail : [docs/baseline.md](../docs/baseline.md).

## Installation sur ot-hmi01

Pendant la phase d'installation (carte NAT présente), depuis la racine du dépôt :

```bash
sudo apt install -y python3-venv
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin hmi
sudo install -d /opt/ot-soc/hmi
sudo install -d -o hmi -g hmi /var/log/ot-soc
sudo cp hmi/hmi_poller.py hmi/requirements.txt /opt/ot-soc/hmi/
sudo python3 -m venv /opt/ot-soc/hmi/.venv
sudo /opt/ot-soc/hmi/.venv/bin/pip install -r /opt/ot-soc/hmi/requirements.txt
```

Premier échange avec l'automate (10 cycles, une ligne par cycle) :

```bash
/opt/ot-soc/hmi/.venv/bin/python /opt/ot-soc/hmi/hmi_poller.py --plc 10.50.10.10 --cycles 10 -v
```

Service permanent :

```bash
sudo cp hmi/hmi-poller.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now hmi-poller
journalctl -u hmi-poller -f
```

L'unité tourne sous l'utilisateur `hmi`, avec un système de fichiers en lecture seule hors `/var/log/ot-soc` (`ProtectSystem=strict`).

## Revenir à un état sain

Avant un essai, prendre un snapshot daté, VM éteinte (`clean-baseline-AAAAMMJJ`). Depuis le PC hôte :

```powershell
vmrun stop ot-hmi01.vmx soft
vmrun snapshot ot-hmi01.vmx clean-baseline-20270101
vmrun start ot-hmi01.vmx nogui
```

Pour y revenir : `vmrun stop`, `vmrun revertToSnapshot ot-hmi01.vmx clean-baseline-20270101`, puis `vmrun start`.

Essayé sur le lab le 01/01/2027 ([relevé](../docs/preuves/2027-01-01-restauration-ihm.txt)) : le polling reprend seul 16 s après l'ordre de démarrage, l'heure est resynchronisée et les 621 lectures suivantes restent à 1 s (0,990 à 1,008 s). Chaque arrêt lève une alerte `Polling_Silence` sur la sonde, 3 s après la dernière lecture : c'est attendu.

Le retour efface tout ce que la VM a écrit depuis le snapshot, journal CSV compris. Copier le CSV avant.

## Options

| Option | Défaut | Rôle |
|---|---|---|
| `--plc` | 10.50.10.10 | IP de l'automate |
| `--port` | 502 | Port Modbus/TCP |
| `--unit` | 1 | Unit ID |
| `--periode` | 1.0 | Période de la classe rapide (s) |
| `--lent` | 10 | Classe lente = 1 cycle sur N |
| `--csv` | — | Journal CSV des valeurs lues |
| `--cycles` | 0 | Nombre de cycles (0 = infini) |
| `-v` | — | Une ligne de log par cycle |
