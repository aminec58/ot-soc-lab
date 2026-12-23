# Détection d'anomalies (jalon 4, préparation)

Un modèle qui n'a vu que le trafic normal repère-t-il les écarts aussi bien que les règles ? Le code est prêt ; **la réponse attend les données du lab** : 24 h de trafic réel, puis les scénarios joués depuis `ot-test01`.

```bash
pip install -r ml/requirements.txt
python3 ml/fenetres.py normal/modbus_detailed.log -o normal.csv
python3 ml/fenetres.py essai/modbus_detailed.log --journal essai.jsonl -o test.csv
python3 ml/entrainer.py normal.csv --test test.csv -o modele.joblib
```

`fenetres.py` n'a besoin que de Python 3. Données et modèles restent hors Git.

## Comment ça marche

1. Le trafic est découpé en fenêtres de 20 s, assez pour contenir deux cycles lents de 10 s. Une nouvelle fenêtre commence toutes les 5 s.
2. Chaque fenêtre est décrite par 11 variables lisibles par un analyste : nombre de maîtres, d'écritures, d'exceptions, rythme FC1, etc. La liste, avec l'intérêt de chacune, est en tête de `fenetres.py`. Ni adresse IP ni heure : le modèle apprendrait le lab par cœur.
3. Deux détecteurs apprennent le trafic normal : une **référence** (écart à la moyenne, en écarts-types) et une **Isolation Forest**.
4. Le seuil vient d'un budget de fausses alertes par jour, fixé avant de regarder les scénarios.

**Étiquettes.** Chaque requête du journal de [run.py](../tests/scenarios/README.md) est retrouvée dans les journaux par port source, transaction et heure. On n'étiquette donc pas une plage horaire au hasard.

## Premier essai, en cellule simulée

Une dizaine de minutes de trafic normal seulement : cet essai vérifie le code, **pas la performance**. Avec si peu de trafic, le nombre de fausses alertes ne veut rien dire. [Sorties](../docs/preuves/2026-12-23-ia-essai-simule.txt).

Il montre déjà une limite. Six variables ne changent jamais dans le trafic normal : 1 maître, 0 écriture, 0 exception. Une Isolation Forest ne peut pas apprendre à couper sur une variable constante : elle ignore donc une écriture et ne la remarque que par ses effets, comme une requête de plus. Dans cet essai, elle manque même l'inondation, que la référence voit dans chaque fenêtre. Sur ce réseau, le modèle simple a l'avantage ; à confirmer sur le vrai trafic.

## Ce que le modèle ne verra pas

- Les connexions sans échange Modbus (D12) et l'accès à l'API 8443 (D13) : ils ne sont pas dans `modbus_detailed.log`.
- La cause : il dit « inhabituel », la règle dit « écriture d'une consigne ». Il ne remplace pas les règles et ne doit pas ouvrir seul une alerte critique.

[Retour à l'accueil](../README.md)
