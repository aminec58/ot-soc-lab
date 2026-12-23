# Preuves

Chaque commit est rattaché à une preuve : ce que le dépôt affirme doit pouvoir être vérifié par un lecteur.

## Règle, à partir du 23/12/2026

Le message de commit se termine par une ligne `Preuve:`, une par preuve :

```text
feat(zeek): détecte toute écriture Modbus

Pourquoi ce changement.

Preuve: docs/preuves/2027-01-05-notice-ecriture-fc6.txt
```

| Cible admise | Quand l'utiliser |
|---|---|
| Fichier de `docs/preuves/` ou `docs/images/`, présent dans le commit | Sortie de commande, extrait de journal, capture d'écran |
| `https://github.com/aminec58/ot-soc-lab/actions/runs/<numéro>` | Résultat produit par la CI |

- **Nom de fichier** : `AAAA-MM-JJ-sujet.txt` ou `.png`.
- **Contenu** : la commande, la machine, la date, puis la sortie réelle, non retouchée. Un extrait coupé est signalé comme tel.
- **Relecture avant commit** : ni secret, ni nom de compte, ni chemin personnel, ni adresse publique. Pas de pcap ni de journal complet.
- **Illustration** : un dessin de `docs/illustrations/` explique, il ne prouve rien. La CI le refuse comme preuve.
- **Correction de texte** : la preuve est la mesure ou la capture qui justifie la correction.
- **Pas de preuve, pas de commit** : une affirmation non vérifiée s'écrit « à valider » dans la documentation.

La CI applique la règle avec [`scripts/check_preuves.py`](../../scripts/check_preuves.py). Elle contrôle que la preuve existe, pas qu'elle démontre le changement : cela reste à la relecture.

Lister les commits et leurs preuves :

```bash
git log --no-merges --format='%h %s%n    %(trailers:key=Preuve,valueonly,separator=%x2C )'
```

## Commits antérieurs à la règle

L'historique n'est pas réécrit. Ce tableau rattache après coup les 24 commits existants à ce qui les prouve, et dit quand rien ne le fait.

- **Oui** : une pièce du dépôt ou de la CI montre le résultat.
- **Partielle** : la pièce ne couvre qu'une partie du commit, ou le résultat est retranscrit sans sa pièce d'origine.
- **Aucune** : pas de pièce conservée, ou choix de rédaction qui ne se mesure pas.

| Commit | Objet | Preuve | Pièce et limites |
|---|---|---|---|
| `9d614a8` | Architecture et plan d'adressage | Partielle | [Runtime sur ot-plc01, 10.50.10.10](../images/editor-runtime-status.png). L'isolement de la cellule n'a pas encore de preuve. |
| `5984e4e` | Programme de l'automate et tests | Oui | [8 tests réussis en CI](2026-12-23-ci-automate-8-tests.txt), sur des fichiers inchangés depuis ce commit |
| `a7d9524` | IHM de référence | Partielle | [Mesures et extrait de sortie](../baseline.md#mesure-sur-le-runtime-réel-23122026), script inchangé depuis. Le pcap n'est pas publié. |
| `5618331` | Analyse des dossiers de référence | Aucune | Travail d'analyse ; les dossiers ne sont pas publiés |
| `980653c` | Lien vers l'analyse dans le README | Aucune | Rédaction |
| `53b1015` | Avancement du README | Aucune | Rédaction |
| `2e34f5f` | Exclusion des clés et captures | Oui | [Règles vérifiées après coup](2026-12-23-gitignore.txt) |
| `f47ee44` | CLAUDE.md | Aucune | Rédaction |
| `c562fde` | track-memmap et relecture des consignes | Partielle | [Consignes relues toutes les 10 s](../baseline.md#mesure-sur-le-runtime-réel-23122026). Le comportement de track-memmap n'a pas été testé sur la sonde. |
| `0c56ba8` | Pas d'agent Wazuh sur l'automate | Aucune | Décision de conception |
| `6443fea` | `%QW` fixé à 1024 | Partielle | [Réglage dans l'Editor](../images/editor-serveur-modbus.png). Le décalage à l'adresse 5 sans ce réglage n'a pas été capturé. |
| `ba3f33b` | Segments du serveur Modbus | Partielle | [Réglage](../images/editor-serveur-modbus.png) et [automate en marche](../images/editor-automate-running.png). L'erreur de compilation n'a pas été capturée. |
| `dde8827` | Mesure sur 60 cycles | Partielle | [Résultats retranscrits](../baseline.md#mesure-sur-le-runtime-réel-23122026) ; pcap non publié |
| `052af04` | Avancement et capture du runtime | Oui | [Runtime Status](../images/editor-runtime-status.png) |
| `838e8ac` | Cause des gels de VM | Partielle | [Écritures disque bloquées de 41 à 54 s](2026-12-23-gels-vm.txt), VMs alors sur le SSD USB. Le lien avec les gels reste une déduction. |
| `11ef5a2` | CI | Oui | [Exécution 51296265198](https://github.com/aminec58/ot-soc-lab/actions/runs/51296265198) |
| `58f92db` | Mesure sur 600 cycles | Partielle | [Sortie de `check_baseline.py`](2026-12-23-check-baseline-600-cycles.txt) sur cette capture ; pcap non publié |
| `4ce43f6` | Fusion de la PR 4 (CI) | Oui | [Exécution 51298657972](https://github.com/aminec58/ot-soc-lab/actions/runs/51298657972) |
| `df5932e` | Fusion de la PR 1 (CLAUDE.md) | Aucune | Voir `f47ee44`. La [CI](https://github.com/aminec58/ot-soc-lab/actions/runs/51299494190) est verte mais ne contrôle pas ce texte. |
| `aa751a0` | Fusion de la PR 2 (contradictions) | Partielle | Voir `c562fde`, `0c56ba8` et `6443fea`. CI annulée par la fusion suivante. |
| `7637d03` | Fusion de la PR 3 (jalon 1) | Partielle | Voir `ba3f33b` à `58f92db` ; [CI verte](https://github.com/aminec58/ot-soc-lab/actions/runs/51299685097) |
| `d9641c6` | Script `check_baseline.py` (PR 6) | Oui | [20 tests réussis en CI](2026-12-23-ci-python-20-tests.txt), sur des captures synthétiques |
| `dbfd531` | Schéma Mermaid (PR 7) | Partielle | Rendu sur GitHub : [haut](2026-12-23-schema-github-haut.png) et [milieu](2026-12-23-schema-github-milieu.png) du schéma ; le bas (TheHive) n'est pas capturé |
| `bfcee37` | Mise au propre des documents (PR 8) | Partielle | [CI verte](https://github.com/aminec58/ot-soc-lab/actions/runs/51304899700) pour les tests ; les mesures citées viennent de la [baseline](../baseline.md) |
