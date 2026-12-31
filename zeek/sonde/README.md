# Sonde Zeek : configuration de soc-zeek01

Fichiers en service sur la sonde. Les adresses MAC sont remplacées par `XX:XX:XX:XX:XX:XX` : mettre celle de la carte VMnet10 pour `ot-span`, celle de la carte VMnet11 pour `mgmt0`.

| Fichier | Emplacement sur la VM | Rôle |
|---|---|---|
| `10-ot-span.link` | `/etc/systemd/network/` | Nomme la carte `ot-span` et coupe GRO, LRO, TSO et GSO |
| `10-ot-span.network` | `/etc/systemd/network/` | Aucune IP, pas d'ARP, promiscuité |
| `90-ot-span.rules` | `/etc/udev/rules.d/` | Coupe IPv6 sur la carte d'écoute |
| `50-cloud-init.yaml` | `/etc/netplan/` | Gestion en 10.50.20.30 sur VMnet11, sans passerelle ni DNS |
| `60-blocage-ot.yaml` | `/etc/netplan/` | Refuse toute route vers la cellule OT |
| `90-sonde-ot.conf` | `/etc/sysctl.d/` | Interdit le routage entre la cellule OT et la gestion |
| `node.cfg`, `networks.cfg` | `/opt/zeek/etc/` | Écoute de `ot-span`, réseau 10.50.10.0/24 |
| `local-ajouts.zeek` | à la fin de `/opt/zeek/share/zeek/site/local.zeek` | JSON, inventaire Modbus, paquets zkg, règles du lab |
| [`../ot-modbus-*.zeek`](..) | `/opt/zeek/share/zeek/site/ot-soc/` | Règles de détection |
| `zeek.service` | `/etc/systemd/system/` | Démarre Zeek avec la VM |

**Pourquoi couper les regroupements de paquets (GRO, LRO).** La carte fusionnerait plusieurs paquets avant de les donner à Zeek : la sonde ne verrait plus le trafic tel qu'il circule sur le réseau.

**Pourquoi n'avoir ni IP ni ARP.** Une sonde qui répond sur le réseau se découvre et peut être attaquée. Ici, elle écoute sans pouvoir être jointe depuis la cellule OT.

## Installation

Versions en service : Zeek 9.0.2 (paquet `zeek-9.0` du [dépôt officiel](https://docs.zeek.org/en/current/install/install.html) pour Ubuntu 24.04) et ICSNPP-Modbus 2.0.0.

```bash
sudo /opt/zeek/bin/zkg install icsnpp-modbus --version v2.0.0
sudo /opt/zeek/bin/zeekctl install
sudo systemctl enable --now zeek
```

## Contrôles

```bash
ip -br addr show ot-span                               # aucune adresse
cat /sys/class/net/ot-span/statistics/tx_packets       # 0 : rien n'est émis
sudo /opt/zeek/bin/zeekctl status                      # running
```

Après un changement de règles : `zeekctl check`, `zeekctl install`, `systemctl restart zeek`, puis vérifier `loaded_scripts.log` ([exemple](../../docs/preuves/2026-12-31-regle-coupures.txt)).

**Pourquoi pas `zeekctl deploy`.** Lancé en SSH, il rattache Zeek à cette session et non à `zeek.service`. À l'extinction du 30/12, la session s'est fermée la première : Zeek a été coupé 6 s trop tôt et a annoncé un arrêt brutal, sans perte de journaux ([relevé](../../docs/preuves/2026-12-31-regle-coupures.txt)). La tâche `zeekctl cron` pourrait avoir le même effet si elle relance Zeek : pas vérifié.

Après un démarrage à froid, tout repart seul : Zeek écoute 15 s après la VM, `ot-span` n'a pas d'adresse et n'émet rien ([relevé](../../docs/preuves/2026-12-31-sonde-apres-demarrage.txt)).

Sorties réelles : [carte d'écoute](../../docs/preuves/2026-12-23-sonde-carte-ecoute.txt), [statut](../../docs/preuves/2026-12-23-sonde-zeek-statut.txt), [configuration](../../docs/preuves/2026-12-23-sonde-config.txt).

## À savoir

- **Version des règles en service : commit `4d5e693`**, depuis le 31/12/2026 à 12:11 ([mise en service](../../docs/preuves/2026-12-31-regle-coupures.txt)) : une coupure n'y compte plus comme un heartbeat figé.
- **Rejouer une capture sur la sonde : `REGLES= scripts/replay.sh capture.pcap`.** `local.zeek` charge déjà les règles ; sans `REGLES=` vide, elles seraient chargées deux fois.
- `capture_loss.log` affiche 0 %, mais sans avoir compté un seul accusé TCP : il ne prouve pas l'absence de perte.
- `policy/protocols/modbus/track-memmap` n'est pas chargé : bruyant, et inadapté à la détection d'écriture.
- L'horloge suit celle de Windows par VMware Tools, comme l'automate et l'IHM ; `systemd-timesyncd` est désactivé. Les journaux d'avant le 23/12/2026 à 15:29 ont environ 1,2 s d'avance.
- Dans `local.zeek`, `frameworks/files/detect-MHR` est désactivé, car il interroge un service externe. `digest_salt` a une valeur aléatoire propre à la VM, à générer à l'installation et à ne jamais publier ([différences](../../docs/preuves/2026-12-23-sonde-local-zeek.txt)).
- `zeekctl netstats` ne marche pas ici : il manque un module Python. Les paquets perdus se lisent dans `stats.log`, champ `pkts_dropped`.
- La sonde n'a pas Internet. Pour une mise à jour, lui rendre un accès temporaire, hors capture.

**Pourquoi la gestion n'est plus sur le NAT de VMware.** Le service NAT ouvre les connexions depuis Windows, qui a une carte dans la cellule OT. La sonde pouvait donc joindre 10.50.10.1, alors que son routage était à 0. Vu de la cellule, ce trafic aurait eu l'adresse du poste d'ingénierie. La gestion est passée sur VMnet11, un réseau host-only sans NAT, et une route `unreachable` bloque la cellule en plus. Preuve : [avant et après](../../docs/preuves/2026-12-23-isolement-sonde.txt).
