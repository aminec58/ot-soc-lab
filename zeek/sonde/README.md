# Sonde Zeek : configuration de soc-zeek01

Fichiers en service sur la sonde. L'adresse MAC de la carte d'écoute est remplacée par `XX:XX:XX:XX:XX:XX` : mettre celle de la carte VMnet10.

| Fichier | Emplacement sur la VM | Rôle |
|---|---|---|
| `10-ot-span.link` | `/etc/systemd/network/` | Nomme la carte `ot-span` et coupe GRO, LRO, TSO et GSO |
| `10-ot-span.network` | `/etc/systemd/network/` | Aucune IP, pas d'ARP, promiscuité |
| `90-ot-span.rules` | `/etc/udev/rules.d/` | Coupe IPv6 sur la carte d'écoute |
| `90-sonde-ot.conf` | `/etc/sysctl.d/` | Interdit le routage entre la cellule OT et la gestion |
| `node.cfg`, `networks.cfg` | `/opt/zeek/etc/` | Écoute de `ot-span`, réseau 10.50.10.0/24 |
| `local-ajouts.zeek` | à la fin de `/opt/zeek/share/zeek/site/local.zeek` | JSON, inventaire Modbus, paquets zkg |
| `zeek.service` | `/etc/systemd/system/` | Démarre Zeek avec la VM |

**Pourquoi couper les regroupements de paquets (GRO, LRO).** La carte fusionnerait plusieurs paquets avant de les donner à Zeek : la sonde ne verrait plus le trafic tel qu'il circule sur le réseau.

**Pourquoi n'avoir ni IP ni ARP.** Une sonde qui répond sur le réseau se découvre et peut être attaquée. Ici, elle écoute sans pouvoir être jointe depuis la cellule OT.

## Installation

Versions en service : Zeek 9.0.2 (paquet `zeek-9.0` du [dépôt officiel](https://docs.zeek.org/en/current/install/install.html) pour Ubuntu 24.04) et ICSNPP-Modbus 2.0.0.

```bash
sudo /opt/zeek/bin/zkg install icsnpp-modbus --version v2.0.0
sudo /opt/zeek/bin/zeekctl deploy
sudo systemctl enable --now zeek
```

## Contrôles

```bash
ip -br addr show ot-span                               # aucune adresse
cat /sys/class/net/ot-span/statistics/tx_packets       # 0 : rien n'est émis
sudo /opt/zeek/bin/zeekctl status                      # running
```

Sorties réelles : [carte d'écoute](../../docs/preuves/2026-12-23-sonde-carte-ecoute.txt), [statut](../../docs/preuves/2026-12-23-sonde-zeek-statut.txt), [configuration](../../docs/preuves/2026-12-23-sonde-config.txt).

## À savoir

- `policy/protocols/modbus/track-memmap` n'est pas chargé : bruyant, et inadapté à la détection d'écriture.
- La gestion passe pour l'instant par le NAT de VMware, car la zone SOC n'est pas raccordée. Le routage est à 0 sur la sonde.
- L'horloge de la sonde avait 1,23 s d'avance sur l'automate et l'IHM le 23/12/2026. En tenir compte pour comparer les journaux ; synchronisation à régler.
