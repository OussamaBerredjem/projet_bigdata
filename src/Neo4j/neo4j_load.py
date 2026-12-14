"""neo4j_load.py - charge outputs/Neo4j/host_edges.csv dans Neo4j (nœuds Host + relations COMM)."""
import argparse
import sys
import time
from pathlib import Path
from typing import Any

import pandas as pd
from neo4j import GraphDatabase

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config

CYPHER_MERGE = """
UNWIND $rows AS row
MERGE (a:Host {ip: row.src})
MERGE (b:Host {ip: row.dst})
MERGE (a)-[r:COMM {scenario: row.scenario, proto: row.proto}]->(b)
SET r.flows = row.flows,
    r.malicious_flows = row.malicious_flows,
    r.total_bytes = row.total_bytes,
    r.total_pkts = row.total_pkts,
    r.first_ts = row.first_ts,
    r.last_ts = row.last_ts,
    r.distinct_ports = row.distinct_ports
"""


def load_host_edges(
    csv_path: Path,
    batch_size: int = 2000,
    drop: bool = False,
) -> None:
    """Charge les arêtes agrégées host_edges.csv dans Neo4j par lots."""
    if not csv_path.exists():
        raise FileNotFoundError(
            f"{csv_path} introuvable. Lancez d'abord: python src/MongoDB/05_export_samples.py"
        )

    driver = GraphDatabase.driver(
        config.NEO4J_URI, auth=(config.NEO4J_USER, config.NEO4J_PASSWORD)
    )
    t0 = time.time()
    total = 0

    try:
        with driver.session() as session:
            if drop:
                session.run("MATCH (n:Host) DETACH DELETE n")
            session.run(
                "CREATE CONSTRAINT host_ip_unique IF NOT EXISTS "
                "FOR (h:Host) REQUIRE h.ip IS UNIQUE"
            )

            for chunk in pd.read_csv(csv_path, chunksize=batch_size):
                rows: list[dict[str, Any]] = [
                    {
                        "scenario": str(rec["scenario"]),
                        "src": str(rec["id_orig_h"]),
                        "dst": str(rec["id_resp_h"]),
                        "proto": str(rec["proto"]),
                        "flows": int(rec["flows"]),
                        "malicious_flows": int(rec["malicious_flows"]),
                        "total_bytes": int(rec["total_bytes"]),
                        "total_pkts": int(rec["total_pkts"]),
                        "first_ts": float(rec["first_ts"]),
                        "last_ts": float(rec["last_ts"]),
                        "distinct_ports": int(rec.get("distinct_ports", 0) or 0),
                    }
                    for rec in chunk.to_dict("records")
                ]
                session.run(CYPHER_MERGE, rows=rows)
                total += len(rows)
                print(f"Loaded {total:,} edges into Neo4j...", flush=True)
    finally:
        driver.close()

    print(f"Done: {total:,} edges loaded into Neo4j in {time.time() - t0:.1f}s")


def main() -> None:
    ap = argparse.ArgumentParser(description="Charge host_edges.csv dans Neo4j")
    ap.add_argument(
        "--csv",
        default=str(config.OUTPUTS_NEO4J_DIR / "host_edges.csv"),
        help="Chemin vers host_edges.csv",
    )
    ap.add_argument("--batch-size", type=int, default=2000)
    ap.add_argument(
        "--drop",
        action="store_true",
        help="Supprime les nœuds Host existants avant le chargement",
    )
    args = ap.parse_args()
    load_host_edges(Path(args.csv), batch_size=args.batch_size, drop=args.drop)


if __name__ == "__main__":
    main()
