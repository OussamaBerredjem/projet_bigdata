"""Genere results/BENCHMARK_RESULTS.md a partir des CSV/JSON produits par les benchmarks."""
import csv
import json
import os
import sys

R = sys.argv[1] if len(sys.argv) > 1 else "results"


def load(name):
    p = os.path.join(R, name)
    if not os.path.exists(p):
        return None
    with open(p, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def jload(name):
    p = os.path.join(R, name)
    if not os.path.exists(p):
        return {}
    with open(p, encoding="utf-8") as f:
        return json.load(f)


def esc(x):
    return str(x).replace("|", "/")


def table(rows):
    out = ["| Test | Runs | 1re exec (ms) | Mediane (ms) | P95 (ms) | Debit (ops/s) | Notes |",
           "|---|---|---|---|---|---|---|"]
    for r in rows:
        out.append(f"| {r['test']} | {r['runs']} | {r['first_ms']} | {r['median_ms']} | "
                   f"{r['p95_ms']} | {r['ops_per_sec']} | {esc(r['notes'])} |")
    return "\n".join(out)


def speedups(rows, a_suffix, b_suffix, label):
    med = {r["test"]: r for r in rows if r["median_ms"] not in ("", None)}
    out = []
    for name, r in med.items():
        if name.endswith(b_suffix):
            base = name[: -len(b_suffix)]
            other = med.get(base + a_suffix)
            if other and float(other["median_ms"]) > 0:
                out.append(f"| {base} | {r['median_ms']} | {other['median_ms']} | "
                           f"x{float(r['median_ms']) / float(other['median_ms']):.1f} |")
    if not out:
        return ""
    return (f"\n**{label}**\n\n| Requete | Sans ({b_suffix.strip('_')}) ms | Avec ({a_suffix.strip('_')}) ms | Gain |\n"
            "|---|---|---|---|\n" + "\n".join(out) + "\n")


lines = ["# Resultats des benchmarks Redis et Neo4j\n",
         "Ces chiffres sont produits par `bench_redis.py` et `bench_neo4j.py` sur la machine "
         "de l'equipe. Les temps absolus dependent du materiel ; seuls les rapports sont comparables.\n"]

rm, nm = jload("redis_meta.json"), jload("neo4j_meta.json")
red, neo = load("redis_bench.csv"), load("neo4j_bench.csv")

if red:
    lines += ["\n## Redis\n", f"Version : {rm.get('redis_version')} | machine : {rm.get('platform')} | "
              f"date : {rm.get('date')}\n",
              f"Cles avant/apres : {rm.get('dbsize_before')} / {rm.get('dbsize_after')} | "
              f"memoire : {rm.get('used_memory_human_before')} -> {rm.get('used_memory_human_after')} "
              f"(pic {rm.get('used_memory_peak_human')})\n", table(red)]
    # pipeline vs sequentiel
    byname = {r["test"]: r for r in red}
    s, p = byname.get("hset__single"), byname.get("hset__pipe1000")
    if s and p and s["ops_per_sec"] and p["ops_per_sec"]:
        lines.append(f"\n**Effet du pipeline (HSET)** : {s['ops_per_sec']} ops/s sans pipeline contre "
                     f"{p['ops_per_sec']} ops/s avec lots de 1000 "
                     f"(x{float(p['ops_per_sec']) / float(s['ops_per_sec']):.1f}).\n")
else:
    lines.append("\n## Redis\n\n(pas de resultats : lancer `python bench_redis.py`)\n")

if neo:
    lines += ["\n## Neo4j\n", f"Machine : {nm.get('platform')} | date : {nm.get('date')} | "
              f"noeuds : {nm.get('nodes')} | relations : {nm.get('relationships')}\n",
              table(neo), speedups(neo, "__index", "__scan", "Effet de l'index")]
    if nm.get("indexes"):
        lines.append("\nIndex presents : " + ", ".join(
            f"{i['name']} ({i['state']})" for i in nm["indexes"]) + "\n")
else:
    lines.append("\n## Neo4j\n\n(pas de resultats : lancer `python bench_neo4j.py`)\n")

mb = load("mongo_bench.csv")
if mb:
    lines += ["\n## MongoDB (collection de test flows_bench)\n",
              "| Phase | Test | Mediane (s) | Min (s) | Plan |", "|---|---|---|---|---|"]
    for r in mb:
        lines.append(f"| {r['phase']} | {r['name']} | {r['median_s']} | {r.get('min_s', '')} | {r.get('plan', '')} |")
    by = {(r["phase"], r["name"]): r for r in mb}
    sp = []
    for (ph, name), a in by.items():
        b = by.get(("with_index", name))
        if ph == "no_index" and b and a["median_s"] not in ("", None) and float(b["median_s"]) > 0:
            sp.append(f"| {name} | {a['median_s']} | {b['median_s']} | x{float(a['median_s']) / float(b['median_s']):.1f} |")
    if sp:
        lines += ["\n**Effet de l'index (MongoDB)**\n", "| Requete | Sans index (s) | Avec index (s) | Gain |",
                  "|---|---|---|---|"] + sp
    lines.append("")

earlier = load("measured_earlier.csv")
if earlier:
    lines += ["\n## Mesures deja relevees pendant le projet\n",
              "| Composant | Mesure | Valeur | Unite | Source |", "|---|---|---|---|---|"]
    for r in earlier:
        lines.append(f"| {r['component']} | {r['metric']} | {r['value']} | {r['unit']} | {esc(r['source'])} |")

with open(os.path.join(R, "BENCHMARK_RESULTS.md"), "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
print("->", os.path.join(R, "BENCHMARK_RESULTS.md"))
