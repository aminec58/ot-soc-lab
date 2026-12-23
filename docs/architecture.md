# Architecture du lab

Référence du jalon 1 : réseau, rôles des machines, choix de conception. Sert de base à la sonde (jalon 2) et aux règles Zeek (jalon 3).

## Décisions

- **Automate : OpenPLC Runtime v4.** La v3 est en fin de vie (non maintenue). Le programme est compilé par OpenPLC Editor v4 (compilateur STruC++) puis téléversé sur le runtime (API HTTPS 8443). Le même fichier ST compile aussi sous MatIEC (v3).
- **Runtime en Docker `--network host`** (installeur officiel) : Modbus écoute directement sur l'IP de la VM, sans NAT.
- **Cellule OT plate** (Purdue N1–N2 dans une même zone IEC 62443), isolée sur un VMnet host-only sans passerelle ni DHCP.
- **Sonde passive** : interface d'écoute sans IP, en promiscuité sur le VMnet OT. VMware Workstation n'a pas de SPAN configurable ; une carte en promiscuité sur le même VMnet reçoit tout le trafic du segment (comportement hub), ce qui en fait l'équivalent fonctionnel d'un port miroir.
- **Station en lecture seule** : l'IHM n'émet que FC1 et FC3. Toute écriture (FC5/6/15/16) est anormale par construction.
- **Pas d'agent Wazuh sur l'automate** : pour joindre le SOC, il faudrait une seconde carte réseau sur ot-plc01, et un automate compromis pourrait servir de passage vers la zone SOC. La cellule est surveillée par la seule sonde Zeek. Contrepartie assumée : les journaux internes de la VM automate et le contenu des échanges TLS sur 8443 ne sont pas visibles.

## Schéma

```text
          Zone SOC (VMnet Home SOC, 10.50.20.0/24)
     Elastic .10      Wazuh .11      TheHive .12
                         ^ logs JSON
                +--------+---------+
                | soc-zeek01       |  ens33 10.50.20.30 (gestion)
                | Zeek 9.0 LTS     |  ens37 sans IP, promisc
                +--------^---------+
                         | copie passive (VMnet = hub)
 ====== VMnet10 "OT-CELL" 10.50.10.0/24, sans GW ni DHCP ======
     |              |               |               |
  EWS .1        PLC .10          HMI .20         TEST .66
  (hôte,        OpenPLC v4       hmi_poller      (jalon 3,
  Editor v4)    502 / 8443       maître unique   hors whitelist)
```

## Plan d'adressage

| Segment | VMware | Hôte | IP | Rôle |
|---|---|---|---|---|
| OT-CELL | VMnet10 host-only, DHCP off | ot-plc01 | 10.50.10.10 | OpenPLC v4 : 502/tcp Modbus, 8443/tcp API Editor |
| OT-CELL | | ot-hmi01 | 10.50.10.20 | IHM de référence, seul maître Modbus autorisé |
| OT-CELL | adaptateur hôte VMnet10 | EWS (hôte Windows) | 10.50.10.1 | OpenPLC Editor v4 ; adaptateur activé seulement en session d'ingénierie |
| OT-CELL | | ot-test01 | 10.50.10.66 | Générateur d'écarts (jalon 3), hors whitelist |
| OT-CELL | | soc-zeek01 (ens37) | — | Écoute passive, promiscuité, ARP off |
| SOC | VMnet du Home SOC | Elastic / Wazuh / TheHive | 10.50.20.10 / .11 / .12 | Stack existante (adapter à la plage réelle) |
| SOC | | soc-zeek01 (ens33) | 10.50.20.30 | Gestion de la sonde, export des logs |
| NAT | VMnet8 | — | DHCP | Installation uniquement, carte retirée ensuite |

## Sonde Zeek — conception (jalon 2)

- VM `soc-zeek01` : Ubuntu Server 24.04, 2 vCPU, 4 Go RAM, 40 Go ; ens33 sur le VMnet SOC (10.50.20.30), ens37 sur VMnet10 sans IP (promisc, `arp off`, GRO/LRO désactivés).
- Zeek 9.0 LTS (paquet OBS `zeek-9.0`, préfixe `/opt/zeek`), zeekctl en standalone sur ens37, `networks.cfg` = 10.50.10.0/24.
- `local.zeek` : `policy/tuning/json-logs` (requis par l'intégration Elastic), `policy/protocols/modbus/known-masters-slaves` (known_modbus.log). `policy/protocols/modbus/track-memmap` reste désactivé : bruyant et inadapté à la détection d'écriture, voir [analyse des dossiers](analyse-dossiers.md).
- ICSNPP-Modbus (CISA) via `zkg install icsnpp-modbus` : modbus_detailed.log (adresses, quantités, valeurs) + logs mask_write / read_write_multiple / read_device_identification.
- Script de détection maison (jalon 3) → notice.log, paramétré par la baseline de l'IHM de référence.
- Export : Elastic Agent + intégration Zeek (flux modbus, conn, notice, known_*), intégration Custom Logs pour les logs ICSNPP ; agent Wazuh de la sonde lisant notice.log en JSON + règles locales → TheHive.
- Horloge : synchro VMware Tools sur toutes les VMs (la cellule OT n'a pas de NTP).
- Baseline : 24 h de pcap sur ens37, rejouée avec `zeek -Cr` pendant le développement des règles.
