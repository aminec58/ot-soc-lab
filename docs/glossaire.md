# Glossaire

| Terme | En mots simples |
|---|---|
| **Automate (PLC)** | Ordinateur industriel qui commande une machine : ici, une pompe et une vanne. |
| **Baseline** | Description mesurée du trafic normal. Tout écart devient suspect. |
| **Coil** | Valeur tout ou rien de l'automate, par exemple « pompe en marche ». |
| **Consigne** | Réglage que l'automate suit, par exemple « démarrer la pompe à 30 % ». |
| **EWS** | Poste d'ingénierie, d'où l'on programme l'automate. |
| **Exception Modbus** | Réponse d'erreur de l'automate, par exemple à une demande adressée au mauvais appareil. |
| **FC (function code)** | Numéro qui dit ce que demande un message Modbus. FC1 et FC3 lisent ; FC5, FC6, FC15 et FC16 écrivent. |
| **HH / LL** | Alarmes de niveau très haut et très bas de la cuve. |
| **HR (holding register)** | Case mémoire de l'automate qui contient un nombre : niveau, débit, consigne. |
| **ICS / OT** | Informatique industrielle : celle qui agit sur des machines, et pas seulement sur des données. |
| **ICSNPP-Modbus** | Extension de Zeek qui détaille chaque échange Modbus : adresse, quantité, valeur. |
| **IHM (HMI)** | Écran de l'opérateur, qui affiche l'état de la station. |
| **Maître Modbus** | Machine qui pose les questions à l'automate. Ici, une seule y est autorisée : l'IHM. |
| **MITRE ATT&CK for ICS** | Catalogue public des techniques d'attaque contre les systèmes industriels. |
| **Modbus/TCP** | Langage simple et ancien des automates, sur le port 502. Il ne prévoit ni mot de passe ni chiffrement. |
| **Pcap** | Fichier qui contient une copie brute du trafic réseau. |
| **Polling** | Interrogation régulière de l'automate par l'IHM, ici toutes les secondes. |
| **Port miroir (SPAN)** | Copie du trafic d'un réseau vers une sonde, sans le perturber. |
| **SIEM** | Outil qui rassemble les journaux et les alertes. Ici, Elastic et Wazuh. |
| **SOC** | Équipe et outils qui surveillent la sécurité. |
| **TheHive** | Outil de suivi des incidents de sécurité. |
| **Unit ID** | Numéro de l'appareil visé par un message Modbus. Ici, seul le numéro 1 répond. |
| **Wazuh** | Outil qui analyse les journaux et déclenche des alertes. |
| **Zeek** | Outil qui écoute le trafic et en écrit un résumé lisible, comme `modbus.log`. |

[Retour à la documentation](README.md)
