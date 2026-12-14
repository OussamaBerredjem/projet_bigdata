Salut, ma partie (données + MongoDB) est prête.

Contenu du zip `projet_bigdata_p1.zip`: tout le code, la doc (`docs/CONTRAT_DONNEES.md`), les rapports (`reports/`).
Données: 325 309 946 flux nettoyés (IoT-23, 23 captures, 0 ligne supprimée), 99% sont malveillants (déséquilibre jusqu'à 11 025:1 selon la capture).

Pour commencer:
1. Dézipper dans un dossier `projet_bigdata`, `python -m venv .venv`, activer, `pip install -r requirements.txt`
2. `docker compose up -d` (Mongo 27017, Neo4j 7474/7687, Redis 6379)
3. Utilisez d'abord le dossier `outputs/` (petits fichiers), pas les 20 GB:
   - Personne 2: `host_edges.csv` (graphe Neo4j) et `minute_counts.csv` (compteurs Redis)
   - Personne 3: `flows_sample.parquet` (échantillon équilibré avec `sample_weight`)
4. Si vous voulez les données complètes: `data/clean/*.parquet` (un fichier par capture) ou Mongo `iot23.flows` (index déjà créés)

À ne PAS utiliser comme features: label, detailed_label, is_malicious, uid, flow_id, scenario, source_file. Split train/test par scénario ou par temps.
Benchmark Mongo (200 000 docs): les index donnent x2 à x70 selon la requête, voir `reports/benchmarks/mongo_bench.md`.
Pour la comparaison Redis vs Mongo (benchmark personne 2), utilisez les mêmes requêtes que `benchmarks/mongo_bench.py`.

Si vous voyez un problème dans les données, dites-le moi et je relance le nettoyage (ne modifiez pas data/clean à la main).
