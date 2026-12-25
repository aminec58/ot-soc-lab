# Scripts

## Vérifier une capture : `check_baseline.py`

Compare une capture Modbus/TCP à la [baseline](../docs/baseline.md) et liste chaque écart. Python 3 seul suffit : les VMs de la cellule OT n'ont pas Internet, donc pas de `tshark` à installer.

```bash
python3 scripts/check_baseline.py baseline-*.pcap --duree-min 24
```

| Code retour | Sens |
|---|---|
| 0 | Conforme : 3 signatures, un seul maître, une session TCP, aucune écriture ni exception |
| 1 | Au moins un écart, détaillé dans la sortie |
| 2 | Capture illisible ou vide |

**Pourquoi c'est utile à la détection.** Les règles du jalon 3 signalent ce qui sort de la baseline. Si la capture de référence contient déjà une écriture, un second maître ou un gel de VM, les seuils calculés dessus sont faux. Le p99,9 de l'intervalle FC1 servira de seuil à la règle de périodicité.

Un écart de plus de 50 % sur un intervalle est signalé comme une rupture, avec son heure UTC. Avant de conclure à une anomalie réseau, chercher un gel de VM à la même heure dans `vmware.log`.

## Capturer 24 h depuis la sonde

La capture se fait sur `soc-zeek01`, carte `ot-span`, service `hmi-poller` actif sur l'IHM. Sans filtre de port, pour garder aussi l'ARP et le trafic inattendu. À exécuter sur la sonde :

```bash
sudo install -d -o tcpdump -g tcpdump -m 750 /var/lib/ot-soc/captures
sudo systemd-run --unit=baseline-capture \
  tcpdump -i ot-span -n -s 0 -G 3600 -W 25 \
  -w '/var/lib/ot-soc/captures/baseline-%Y%m%dT%H%M%S.pcap'
```

- `systemd-run` garde la capture active après la déconnexion SSH. Elle s'arrête seule après 25 fichiers d'une heure : la 25e heure garantit 24 h pleines.
- Taille estimée : 50 Mo pour 24 h.
- Suivi : `systemctl status baseline-capture`. À la fin, `journalctl -u baseline-capture` donne le nombre de paquets perdus par le noyau, 0 attendu.
- Avant de lancer : PC sur secteur, veille coupée **sur secteur, sur batterie et à la fermeture du capot**, mises à jour de Windows suspendues, OpenPLC Editor fermé, VMs démarrées depuis plus de 5 minutes.
- Pendant la capture : ni snapshot, ni pause de VM, ni mise en veille du PC. Chacun crée une fausse rupture de périodicité.

Deux captures ont été lancées, chacune écourtée par une mise en veille du PC passé sur batterie :

| Départ | Trafic propre | Paquets perdus | Preuve |
|---|---|---|---|
| 23/12/2026 16:52:25 | moins de 2 h, non retenue | — | [démarrage](../docs/preuves/2026-12-23-capture-24h-demarrage.txt) |
| 23/12/2026 19:00:18 | **23 h 00 min 37 s**, référence actuelle | 0 | [fin de capture](../docs/preuves/2026-12-24-capture-24h-fin.txt), [mise en veille](../docs/preuves/2026-12-24-capture-24h-veille.txt) |

Six secondes de veille suffisent à tout arrêter : l'automate coupe la session, puis refuse les connexions jusqu'au redémarrage de sa VM.

Les pcaps restent hors Git (`.gitignore`).

## Vérifier les preuves : `check_preuves.py`

Refuse tout commit dont le message n'a pas de ligne `Preuve:` valide. Format : [docs/preuves](../docs/preuves/README.md).

```bash
python3 scripts/check_preuves.py origin/main..HEAD
```

## Rejouer une capture : `replay.sh`

Repasse une capture dans Zeek avec la configuration de la sonde et les règles du lab, puis résume les journaux : codes fonction, signatures, exceptions, rythme FC1, anomalies de protocole et notices. Sert à vérifier qu'une règle modifiée ne crée pas de fausse alerte.

```bash
scripts/replay.sh baseline.pcap      # -g pour garder les journaux
```

| Code retour | Sens |
|---|---|
| 0 | Aucune notice des règles OT |
| 1 | Au moins une notice des règles OT |
| 2 | Rejeu impossible : capture illisible, Zeek absent, aucun échange Modbus |

- **Sans risque pour la sonde** : tout est écrit dans un dossier temporaire, jamais dans `/opt/zeek/logs`.
- **Prérequis** : Zeek, `jq`, et ICSNPP-Modbus pour les signatures. À lancer depuis une copie du dépôt, car le script charge les règles de `zeek/`.
- **Si `local.zeek` charge déjà les règles** : `REGLES= scripts/replay.sh baseline.pcap`, sinon elles seraient définies deux fois.
- **Totaux** : `modbus.log` compte une ligne par requête et une par réponse, donc le double des requêtes affichées par `check_baseline.py`.

Champs de chaque journal : [docs/schema-logs.md](../docs/schema-logs.md).

## Tests

```bash
python3 -m unittest discover -s tests -v
```

`check_baseline.py` : 20 tests sur des captures fabriquées en mémoire : trafic conforme, écriture, maître non autorisé, unit ID inconnu, gel de VM, paquets perdus ou retransmis.

`check_preuves.py` : 8 tests dans un dépôt Git temporaire.

`replay.sh` : 4 tests, avec Docker ou Zeek.

Provoquer des écarts sur le lab : [tests/scenarios](../tests/scenarios/README.md).
