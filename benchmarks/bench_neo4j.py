"""Benchmark Neo4j : comptages, recherche avec/sans index, voisinage, agregations.

Modele attendu : (:Host {ip})-[:COMM {scenario, flows, malicious_flows, ...}]->(:Host)
Index attendus : host_ip (Host.ip) et comm_scenario (COMM.scenario).
Chaque requete : 1 premiere execution (first_ms = demarrage a froid relatif),
puis N executions pour la mediane.
"""
import argparse
import json
import os
import platform
import random
import sys
import time

from neo4j import GraphDatabase

from common import Recorder

ap = argparse.ArgumentParser()
ap.add_argument("--uri", default=os.getenv("NEO4J_URI", "bolt://localhost:7687"))
ap.add_argument("--user", default=os.getenv("NEO4J_USER", "neo4j"))
ap.add_argument("--password", default=os.getenv("NEO4J_PASSWORD"))
ap.add_argument("--database", default=os.getenv("NEO4J_DATABASE", "neo4j"))
ap.add_argument("--label", default="Host")
ap.add_argument("--rel-type", default="COMM")
ap.add_argument("--runs", type=int, default=5, help="repetitions (requetes rapides)")
ap.add_argument("--heavy-runs", type=int, default=3, help="repetitions (parcours complets)")
ap.add_argument("--out", default="results")
args = ap.parse_args()

if not args.password:
    print("Erreur : definir NEO4J_PASSWORD (ou --password).")
    sys.exit(2)

os.makedirs(args.out, exist_ok=True)
random.seed(42)
L, T = args.label, args.rel_type
rec = Recorder("neo4j")
driver = GraphDatabase.driver(args.uri, auth=(args.user, args.password))
driver.verify_connectivity()
session = driver.session(database=args.database)
meta = {"platform": platform.platform(), "python": sys.version.split()[0],
        "date": time.strftime("%Y-%m-%d %H:%M:%S"), "label": L, "rel_type": T}


def run(q, params=None):
    return session.run(q, params or {}).data()


def bench(name, variants, params=None, runs=None, notes=""):
    """variants : [(etiquette, cypher), ...] ; essaie dans l'ordre jusqu'au premier qui marche.
    Renvoie les lignes de la premiere execution."""
    params = params or {}
    runs = runs or args.runs
    last = None
    for label, q in variants:
        try:
            t = time.perf_counter()
            data = run(q, params)
            first = (time.perf_counter() - t) * 1000
        except Exception as e:  # indice non supporte, propriete absente...
            last = e
            continue
        ms = []
        for _ in range(runs):
            t = time.perf_counter()
            run(q, params)
            ms.append((time.perf_counter() - t) * 1000)
        rec.latency(name, ms, first_ms=first,
                    notes=(f"variante={label}. " + notes).strip())
        return data
    rec.skip(name, f"{type(last).__name__}: {str(last)[:150]}")
    return None


# ------------------------------------------------------------ metadonnees
try:
    comp = run("CALL dbms.components() YIELD name, versions RETURN name, versions")
    meta["components"] = comp
    idx = run("SHOW INDEXES YIELD name, state, type, labelsOrTypes, properties "
              "RETURN name, state, type, labelsOrTypes, properties")
    meta["indexes"] = idx
except Exception as e:
    meta["meta_error"] = str(e)

rel_keys = set()
d = run(f"MATCH ()-[r:{T}]->() RETURN keys(r) AS k LIMIT 1")
if d:
    rel_keys = set(d[0]["k"])
meta["relationship_properties"] = sorted(rel_keys)
has_scn = "scenario" in rel_keys
has_flows = "flows" in rel_keys
has_mal = "malicious_flows" in rel_keys

# ------------------------------------------------------------ comptages
d = bench("count_nodes", [("count", f"MATCH (h:{L}) RETURN count(h) AS n")])
n_nodes = d[0]["n"] if d else 0
d = bench("count_relationships", [("count", f"MATCH ()-[r:{T}]->() RETURN count(r) AS n")])
n_rels = d[0]["n"] if d else 0
meta["nodes"], meta["relationships"] = n_nodes, n_rels

# ------------------------------------------------------------ hotes de test
hub_ip = None
d = bench("top10_out_degree",
          [("agg", f"MATCH (a:{L})-[r:{T}]->() RETURN a.ip AS ip, count(r) AS c "
                   "ORDER BY c DESC LIMIT 10")],
          runs=args.heavy_runs, notes="parcours complet des relations")
if d:
    hub_ip = d[0]["ip"]
    meta["hub_ip"], meta["hub_out_degree"] = hub_ip, d[0]["c"]

rand_ip = None
if n_nodes:
    rows = run(f"MATCH (h:{L}) RETURN h.ip AS ip SKIP $k LIMIT 1",
               {"k": random.randrange(n_nodes)})
    rand_ip = rows[0]["ip"] if rows else None
meta["random_ip"] = rand_ip

# ------------------------------------------------------------ index vs scan : noeud
for tag, ip in (("hub", hub_ip), ("random", rand_ip)):
    if not ip:
        rec.skip(f"node_by_ip_{tag}", "ip de test indisponible")
        continue
    bench(f"node_by_ip_{tag}__index",
          [("hint_index", f"MATCH (h:{L}) USING INDEX h:{L}(ip) WHERE h.ip = $ip RETURN count(h) AS n"),
           ("auto", f"MATCH (h:{L}) WHERE h.ip = $ip RETURN count(h) AS n")], {"ip": ip})
    bench(f"node_by_ip_{tag}__scan",
          [("hint_scan", f"MATCH (h:{L}) USING SCAN h:{L} WHERE h.ip = $ip RETURN count(h) AS n"),
           ("toString", f"MATCH (h:{L}) WHERE toString(h.ip) = $ip RETURN count(h) AS n")],
          {"ip": ip}, runs=args.heavy_runs, notes="sans utiliser l'index")

# ------------------------------------------------------------ index vs scan : relation
if has_scn:
    d = bench("rels_per_scenario",
              [("agg", f"MATCH ()-[r:{T}]->() RETURN r.scenario AS s, count(r) AS c "
                       "ORDER BY c ASC")],
              runs=args.heavy_runs, notes="agregation sur toutes les relations")
    if d:
        meta["scenarios_in_graph"] = len(d)
        picks = {"selective": d[0]["s"], "wide": d[-1]["s"]}
        meta["scenario_selective"] = {"name": d[0]["s"], "relationships": d[0]["c"]}
        meta["scenario_wide"] = {"name": d[-1]["s"], "relationships": d[-1]["c"]}
        for tag, sc in picks.items():
            bench(f"rel_by_scenario_{tag}__index",
                  [("hint_index", f"MATCH ()-[r:{T}]->() USING INDEX r:{T}(scenario) "
                                  "WHERE r.scenario = $s RETURN count(r) AS n"),
                   ("auto", f"MATCH ()-[r:{T}]->() WHERE r.scenario = $s RETURN count(r) AS n")],
                  {"s": sc}, notes=f"scenario={sc}")
            bench(f"rel_by_scenario_{tag}__scan",
                  [("hint_scan", f"MATCH ()-[r:{T}]->() USING SCAN r:{T} "
                                 "WHERE r.scenario = $s RETURN count(r) AS n"),
                   ("toString", f"MATCH ()-[r:{T}]->() WHERE toString(r.scenario) = $s "
                                "RETURN count(r) AS n")],
                  {"s": sc}, runs=args.heavy_runs, notes=f"scenario={sc}, sans index")
else:
    rec.skip("rel_by_scenario", "propriete 'scenario' absente des relations")

# ------------------------------------------------------------ voisinage
for tag, ip in (("hub", hub_ip), ("random", rand_ip)):
    if not ip:
        continue
    bench(f"neighbors_out_{tag}",
          [("out", f"MATCH (a:{L} {{ip: $ip}})-[r:{T}]->(b) "
                   "RETURN count(r) AS rels, count(DISTINCT b) AS voisins")],
          {"ip": ip})
    bench(f"two_hop_{tag}",
          [("2hop", f"MATCH (a:{L} {{ip: $ip}})-[:{T}]->(b) WITH DISTINCT b LIMIT 200 "
                    f"MATCH (b)-[:{T}]->(c) RETURN count(DISTINCT c) AS n")],
          {"ip": ip}, notes="limite a 200 voisins de depart")

# ------------------------------------------------------------ agregations globales
if has_flows:
    bench("sum_flows_total",
          [("agg", f"MATCH ()-[r:{T}]->() RETURN sum(r.flows) AS total")],
          runs=args.heavy_runs)
if has_mal:
    bench("top10_malicious_pairs",
          [("agg", f"MATCH (a:{L})-[r:{T}]->(b:{L}) WHERE r.malicious_flows > 0 "
                   "RETURN a.ip AS src, b.ip AS dst, r.malicious_flows AS m "
                   "ORDER BY m DESC LIMIT 10")],
          runs=args.heavy_runs)

session.close()
driver.close()
rec.save(os.path.join(args.out, "neo4j_bench.csv"))
with open(os.path.join(args.out, "neo4j_meta.json"), "w", encoding="utf-8") as f:
    json.dump(meta, f, indent=2, ensure_ascii=False, default=str)
