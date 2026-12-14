"""05_export_samples.py - fabrique des fichiers PETITS pour les personnes 2 et 3 (personne 1).

Les 325M de lignes de data/clean/ sont trop grosses pour Neo4j et pour le ML.
Ce script lit data/clean/*.parquet (avec duckdb, par fichier, sans tout charger en memoire)
et produit 3 choses dans outputs/ :

  1. host_edges.parquet / .csv   -> pour Neo4j (personne 2): une ligne = un lien Host -> Host par scenario
  2. minute_counts.parquet / .csv -> pour Redis (personne 2): flows par minute et par scenario
  3. flows_sample.parquet        -> pour le ML + EDA (personne 3): echantillon stratifié

L'echantillon garde au maximum --cap lignes par (scenario, detailed_label). Comme ca les classes
rares (attaques peu frequentes) restent presentes et le déséquilibre est réduit.
Chaque ligne de l'echantillon a une colonne `sample_weight` (= 1 / probabilité de tirage) pour
pouvoir retrouver les vraies proportions si besoin.

usage:
    python 05_export_samples.py                  # valeurs par defaut (cap=20000)
    python 05_export_samples.py --cap 50000      # echantillon plus gros
    python 05_export_samples.py --by-port        # une arete par (src, dst, proto, port dst) (plus gros)
"""
import argparse
import json
import shutil
import sys
import time
from pathlib import Path
from typing import Any

import duckdb

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from config import CLEAN_DIR, OUTPUTS_DIR, ROOT

EXPORT_DIR = OUTPUTS_DIR
PARTS_DIR = EXPORT_DIR / "_parts"

# colonnes gardees dans l'echantillon (tout sauf flow_id/source_file/raw_row qui servent à la provenance)
SAMPLE_COLUMNS = [
    "scenario", "uid", "ts", "ts_dt", "ts_minute",
    "id_orig_h", "id_orig_p", "id_resp_h", "id_resp_p", "proto", "service",
    "duration", "orig_bytes", "resp_bytes", "conn_state", "missed_bytes", "history",
    "orig_pkts", "orig_ip_bytes", "resp_pkts", "resp_ip_bytes",
    "label", "detailed_label", "is_malicious", "total_bytes", "total_pkts",
]


def q(path):
    """chemin -> texte sql (avec / pour windows aussi)"""
    return str(path).replace("\\", "/").replace("'", "''")


def _scalar(con: duckdb.DuckDBPyConnection, sql: str) -> int:
    row = con.execute(sql).fetchone()
    assert row is not None
    return int(row[0])


def export_one(con, f, cap, by_port, seed):
    scenario = f.stem
    src = f"read_parquet('{q(f)}')"
    stats: dict[str, Any] = {"scenario": scenario}

    # --- 1. aretes Host -> Host
    keys = "id_orig_h, id_resp_h, proto" + (", id_resp_p" if by_port else "")
    extra = "" if by_port else ", count(DISTINCT id_resp_p) AS distinct_ports"
    con.execute(f"""
        COPY (
            SELECT '{scenario}' AS scenario, {keys},
                   count(*) AS flows,
                   sum(is_malicious)::BIGINT AS malicious_flows,
                   sum(total_bytes)::BIGINT AS total_bytes,
                   sum(total_pkts)::BIGINT AS total_pkts,
                   min(ts) AS first_ts, max(ts) AS last_ts {extra}
            FROM {src}
            GROUP BY {keys}
        ) TO '{q(PARTS_DIR / ('edges_' + scenario + '.parquet'))}' (FORMAT PARQUET)
    """)
    stats["edges"] = _scalar(
        con,
        f"SELECT count(*) FROM read_parquet('{q(PARTS_DIR / ('edges_' + scenario + '.parquet'))}')",
    )

    # --- 2. compteurs par minute
    con.execute(f"""
        COPY (
            SELECT '{scenario}' AS scenario, ts_minute,
                   count(*) AS flows,
                   sum(is_malicious)::BIGINT AS malicious_flows,
                   sum(total_bytes)::BIGINT AS total_bytes
            FROM {src}
            GROUP BY ts_minute ORDER BY ts_minute
        ) TO '{q(PARTS_DIR / ('minutes_' + scenario + '.parquet'))}' (FORMAT PARQUET)
    """)

    # --- 3. echantillon stratifié par detailed_label
    # p = min(1, cap / n_label). Tirage deterministe par hash(uid + graine): reproductible et un seul passage.
    counts = con.execute(f"SELECT detailed_label, count(*) FROM {src} GROUP BY detailed_label").fetchall()
    when = " ".join(
        "WHEN '{}' THEN {}".format(str(lab).replace("'", "''"), min(1.0, cap / n)) for lab, n in counts
    )
    p_expr = f"CASE detailed_label {when} ELSE 1.0 END"
    cols = ", ".join(c for c in SAMPLE_COLUMNS if c != "scenario")
    con.execute(f"""
        COPY (
            SELECT '{scenario}' AS scenario, {cols}, 1.0 / p AS sample_weight
            FROM (SELECT *, {p_expr} AS p FROM {src})
            WHERE p >= 1.0 OR (hash(uid || '{seed}') % 1000000) / 1000000.0 < p
        ) TO '{q(PARTS_DIR / ('sample_' + scenario + '.parquet'))}' (FORMAT PARQUET)
    """)
    stats["rows_in"] = _scalar(con, f"SELECT count(*) FROM {src}")
    stats["sample_rows"] = _scalar(
        con,
        f"SELECT count(*) FROM read_parquet('{q(PARTS_DIR / ('sample_' + scenario + '.parquet'))}')",
    )
    return stats


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cap", type=int, default=20000, help="max lignes par (scenario, detailed_label) dans l'echantillon")
    ap.add_argument("--by-port", action="store_true", help="une arete par (src, dst, proto, port dst)")
    ap.add_argument("--seed", type=int, default=42, help="graine du tirage (meme graine = meme echantillon)")
    ap.add_argument("--max-edges", type=int, default=100000,
                    help="max aretes gardees par scenario dans host_edges (les plus actives: flows puis octets)")
    ap.add_argument("--assemble-only", action="store_true",
                    help="ne refait pas le calcul par scenario: assemble seulement les morceaux deja presents dans outputs/_parts")
    ap.add_argument("--keep-parts", action="store_true", help="garde outputs/_parts (pour pouvoir refaire l'assemblage avec --assemble-only)")
    ap.add_argument("--memory", default="4GB", help="limite memoire duckdb")
    args = ap.parse_args()

    files = sorted(CLEAN_DIR.glob("*.parquet"))
    if not files:
        raise SystemExit(f"aucun fichier parquet dans {CLEAN_DIR}")

    if not args.assemble_only:
        if PARTS_DIR.exists():
            shutil.rmtree(PARTS_DIR)
        PARTS_DIR.mkdir(parents=True, exist_ok=True)
    elif not PARTS_DIR.exists():
        raise SystemExit(f"{PARTS_DIR} n'existe pas: lancez d'abord sans --assemble-only")
    for old in EXPORT_DIR.glob("*.*"):          # anciens fichiers finaux (on les refait)
        if old.is_file():
            old.unlink()

    con = duckdb.connect()
    con.execute(f"SET memory_limit='{args.memory}'")
    con.execute(f"SET temp_directory='{q(EXPORT_DIR / '_tmp')}'")
    con.execute("SET threads=4")

    t0 = time.time()
    all_stats: list[dict[str, Any]] = []
    if args.assemble_only:
        for f in files:
            sc = f.stem
            ep, sp = PARTS_DIR / f"edges_{sc}.parquet", PARTS_DIR / f"sample_{sc}.parquet"
            if not (ep.exists() and sp.exists()):
                raise SystemExit(f"morceau manquant pour {sc}: relancez sans --assemble-only")
            all_stats.append({
                "scenario": sc,
                "rows_in": _scalar(con, f"SELECT count(*) FROM read_parquet('{q(f)}')"),
                "edges": _scalar(con, f"SELECT count(*) FROM read_parquet('{q(ep)}')"),
                "sample_rows": _scalar(con, f"SELECT count(*) FROM read_parquet('{q(sp)}')"),
            })
    else:
        for f in files:
            t = time.time()
            s = export_one(con, f, args.cap, args.by_port, args.seed)
            s["seconds"] = round(time.time() - t, 1)
            all_stats.append(s)
            print(f"- {s['scenario']}: {s['rows_in']:,} flows -> {s['edges']:,} edges, "
                  f"{s['sample_rows']:,} sample rows ({s['seconds']}s)")

    neo4j_dir = EXPORT_DIR / "Neo4j"
    redis_dir = EXPORT_DIR / "Redis"
    xgb_dir = EXPORT_DIR / "XG-BOOST"
    mongo_dir = EXPORT_DIR / "MongoDB"
    for d in (neo4j_dir, redis_dir, xgb_dir, mongo_dir):
        d.mkdir(parents=True, exist_ok=True)

    # --- host_stats: un resume par IP source, calcule sur TOUTES les aretes (avant filtrage)
    #     (garde l'information "cette IP a contacté N destinations" meme si les aretes sont filtrées)
    print("host_stats ...")
    con.execute(f"""
        COPY (
            SELECT scenario, id_orig_h,
                   count(*) AS distinct_targets,
                   sum(flows)::BIGINT AS flows,
                   sum(malicious_flows)::BIGINT AS malicious_flows,
                   sum(total_bytes)::BIGINT AS total_bytes
            FROM read_parquet('{q(PARTS_DIR / 'edges_*.parquet')}')
            GROUP BY scenario, id_orig_h
            ORDER BY scenario, distinct_targets DESC
        ) TO '{q(neo4j_dir / 'host_stats.parquet')}' (FORMAT PARQUET, COMPRESSION ZSTD)
    """)

    # --- on filtre les aretes: les --max-edges plus actives par scenario
    print(f"filtrage des aretes (max {args.max_edges:,} par scenario) ...")
    TOP_DIR = PARTS_DIR / "top"
    TOP_DIR.mkdir(exist_ok=True)
    for f in files:
        sc = f.stem
        con.execute(f"""
            COPY (SELECT * FROM read_parquet('{q(PARTS_DIR / ('edges_' + sc + '.parquet'))}')
                  ORDER BY flows DESC, total_bytes DESC LIMIT {args.max_edges})
            TO '{q(TOP_DIR / ('edges_' + sc + '.parquet'))}' (FORMAT PARQUET)
        """)

    # --- on assemble les morceaux
    for name, out_sub, pattern, order in [
        ("host_edges", neo4j_dir, "top/edges_*.parquet", "scenario, flows DESC"),
        ("minute_counts", redis_dir, "minutes_*.parquet", "scenario, ts_minute"),
        ("flows_sample", xgb_dir, "sample_*.parquet", "scenario, ts"),
    ]:
        glob = q(PARTS_DIR / pattern)
        con.execute(f"COPY (SELECT * FROM read_parquet('{glob}') ORDER BY {order}) "
                    f"TO '{q(out_sub / (name + '.parquet'))}' (FORMAT PARQUET, COMPRESSION ZSTD)")
        if name != "flows_sample":   # csv seulement pour neo4j / redis (fichiers plus petits)
            con.execute(f"COPY (SELECT * FROM read_parquet('{q(out_sub / (name + '.parquet'))}')) "
                        f"TO '{q(out_sub / (name + '.csv'))}' (HEADER, DELIMITER ',')")

    # --- rapport
    sample = q(xgb_dir / "flows_sample.parquet")
    dist = con.execute(f"SELECT label, count(*) FROM read_parquet('{sample}') GROUP BY label ORDER BY 2 DESC").fetchall()
    manifest = {
        "cap_per_scenario_label": args.cap,
        "max_edges_per_scenario": args.max_edges,
        "by_port": args.by_port,
        "seed": args.seed,
        "total_seconds": round(time.time() - t0, 1),
        "totals": {
            "flows_in": sum(s["rows_in"] for s in all_stats),
            "edges_before_filter": sum(s["edges"] for s in all_stats),
            "sample_rows": sum(s["sample_rows"] for s in all_stats),
        },
        "sample_label_distribution": {k: v for k, v in dist},
        "per_scenario": all_stats,
    }
    (mongo_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    if not args.keep_parts:
        shutil.rmtree(PARTS_DIR)
    shutil.rmtree(EXPORT_DIR / "_tmp", ignore_errors=True)

    print("\nresume:", json.dumps(manifest["totals"]), manifest["sample_label_distribution"])
    print(f"fichiers dans {EXPORT_DIR}")


if __name__ == "__main__":
    main()