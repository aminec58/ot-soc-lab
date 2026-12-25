# Détection d'anomalies (jalon 4)

Un modèle qui n'a vu que le trafic normal repère-t-il les écarts aussi bien que les règles ? **Pour l'instant, non** : une Isolation Forest entraînée sur 23 h réelles manque tous les écarts simulés. Reste à le confirmer avec les scénarios joués sur le lab, depuis `ot-test01`.

```bash
pip install -r ml/requirements.txt
python3 ml/fenetres.py normal/modbus_detailed.log -o normal.csv
python3 ml/fenetres.py essai/modbus_detailed.log --journal essai.jsonl -o test.csv
python3 ml/entrainer.py normal.csv --test test.csv --exclure 1798057432 -o modele.joblib
```

`fenetres.py` n'a besoin que de Python 3. Données et modèles restent hors Git.

## Comment ça marche

1. Le trafic est découpé en fenêtres de 20 s, assez pour contenir deux cycles lents de 10 s. Une nouvelle fenêtre commence toutes les 5 s.
2. Chaque fenêtre est décrite par 11 variables lisibles par un analyste : nombre de maîtres, d'écritures, d'exceptions, rythme FC1, etc. La liste, avec l'intérêt de chacune, est en tête de `fenetres.py`. Ni adresse IP ni heure : le modèle apprendrait le lab par cœur.
3. Deux détecteurs apprennent le trafic normal : une **référence** (écart à la moyenne, en écarts-types) et une **Isolation Forest**.
4. Le seuil vient d'un budget de fausses alertes par jour, fixé avant de regarder les scénarios.

**Étiquettes.** Chaque requête du journal de [run.py](../tests/scenarios/README.md) est retrouvée dans les journaux par port source, transaction et heure. On n'étiquette donc pas une plage horaire au hasard.

## Résultats

Apprentissage sur [23 h de trafic réel](../docs/baseline.md), soit 16 560 fenêtres. **Les écarts, eux, viennent encore de la cellule simulée** : à refaire avec ceux joués depuis `ot-test01`. [Sorties](../docs/preuves/2026-12-25-ia-23h-reelles.txt).

| | Référence simple | Isolation Forest | Règles Zeek |
|---|---|---|---|
| Écarts vus | 14 types sur 14, dans chaque fenêtre | **Aucun**, même avec 24 fausses alertes admises par jour | [Tous](../docs/preuves/2026-12-23-regles-fenetre-glissante.txt) |
| Trafic normal simulé | 1 fenêtre sur 33 en alerte | 0 sur 33 | Aucune alerte |

Le journal des essais contient 17 scénarios. Trois n'envoient aucune requête Modbus, comme l'accès à l'API 8443 : ils sont absents de ce tableau.

**Pourquoi la forêt ne voit rien.**

- Six variables ne changent jamais en 23 h : 1 maître, 0 écriture, 0 exception. Une Isolation Forest ne peut pas couper sur une variable constante : elle ignore donc une écriture.
- Elle ne mesure pas l'éloignement. 102 requêtes dans une fenêtre ne lui paraissent pas plus étranges que 43, le maximum appris.
- Le trafic réel a ses propres raretés, comme un intervalle de 1,017 s. Elles fixent un seuil que les écarts ne dépassent pas.

**Conclusion.** Sur un réseau aussi régulier, l'Isolation Forest n'apporte rien, telle quelle. La référence voit tout, mais l'épreuve est facile : chaque écart vient d'une seconde machine, et ce seul changement suffit à la déclencher. Les règles le voient déjà, en nommant la cause.

Un saut d'horloge du PC a touché 4 fenêtres. Elles sont retirées avec `--exclure`, sinon le modèle apprendrait qu'un trou de 2,7 s est normal. Un [premier essai](../docs/preuves/2026-12-23-ia-essai-simule.txt) sur dix minutes simulées avait servi à vérifier le code.

## Ce que le modèle ne verra pas

- Les connexions sans échange Modbus (D12) et l'accès à l'API 8443 (D13) : ils ne sont pas dans `modbus_detailed.log`.
- La cause : il dit « inhabituel », la règle dit « écriture d'une consigne ». Il ne remplace pas les règles et ne doit pas ouvrir seul une alerte critique.

[Retour à l'accueil](../README.md)
