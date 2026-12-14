#!/usr/bin/env bash
# run_all.sh - lance toute la chaine de la personne 1 (ingestion -> nettoyage -> mongo -> requêtes)
# usage: bash run_all.sh [--sample]
#   --sample : fabrique d'abord de faux petits fichiers (pour tester sans IoT-23)
set -e

if [ "$1" == "--sample" ]; then
  python src/MongoDB/generate_sample.py --rows 20000
fi

docker compose up -d mongodb
echo "waiting for mongodb ..."
sleep 8

python src/MongoDB/01_ingest.py
python src/MongoDB/02_clean.py
python src/MongoDB/03_mongo_load.py --drop
python src/MongoDB/04_mongo_queries.py
python -m pytest -q
python benchmarks/bench_mongodb.py --rows 200000
echo "all done. see reports/ and data/clean/"
