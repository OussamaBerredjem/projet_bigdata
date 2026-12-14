"""Lance MongoDB, Redis, Neo4j puis genere results/BENCHMARK_RESULTS.md.

Usage (depuis le dossier benchmark_iot23) :
  python run_all.py                      # tout
  python run_all.py --mongo-rows 2000000 # test MongoDB plus gros
  python run_all.py --redis-vs-mongo     # ajoute la comparaison Redis/MongoDB
  python run_all.py --skip-mongo         # sans mongo_bench.py

mongo_bench.py doit rester dans VOTRE depot (il importe config et tests.conftest) :
  - par defaut on le cherche dans <dossier parent>/benchmarks/mongo_bench.py
  - sinon : export IOT23_REPO=/chemin/vers/le/depot
"""
import argparse
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
RESULTS = HERE / "results"

ap = argparse.ArgumentParser()
ap.add_argument("--skip-mongo", action="store_true")
ap.add_argument("--mongo-rows", type=int, default=200_000)
ap.add_argument("--mongo-repeats", type=int, default=5)
ap.add_argument("--redis-vs-mongo", action="store_true")
args = ap.parse_args()

py = sys.executable
RESULTS.mkdir(exist_ok=True)

# 1) MongoDB : le script du depot, lance DEPUIS la racine du depot
if not args.skip_mongo:
    repo = Path(os.getenv("IOT23_REPO", HERE.parent)).resolve()
    script = repo / "benchmarks" / "mongo_bench.py"
    print(f"\n===== mongo_bench.py ({script}) =====")
    if script.exists():
        rc = subprocess.call([py, str(script), "--rows", str(args.mongo_rows),
                              "--repeats", str(args.mongo_repeats),
                              "--out-dir", str(RESULTS)], cwd=repo)
        if rc != 0:
            print(f"!! mongo_bench.py code {rc} (voir message ci-dessus)")
    else:
        print(f"!! introuvable : {script}\n   definir IOT23_REPO ou utiliser --skip-mongo")

# 2) Redis puis 3) Neo4j : scripts de ce dossier
redis_args = ["--mongo"] if args.redis_vs_mongo else []
for name, extra in (("bench_redis.py", redis_args), ("bench_neo4j.py", [])):
    print(f"\n===== {name} =====")
    rc = subprocess.call([py, name, *extra], cwd=HERE)
    if rc != 0:
        print(f"!! {name} code {rc} (voir message ci-dessus)")


# 3) XGBoost
xgb = os.getenv("XGB_SCRIPT")
if xgb and Path(xgb).exists():
    print(f"\n===== XGBoost ({xgb}) =====")
    subprocess.call([py, xgb], cwd=Path(xgb).parent)

subprocess.call([py, "make_report.py"], cwd=HERE)
