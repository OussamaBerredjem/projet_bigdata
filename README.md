# Big Data Analytics Platform — IoT-23

Master 2 Génie Logiciel (2026–2027) — Enseignant : C. Salmi

End-to-end Big Data pipeline for ingesting, cleaning, storing, querying, and analyzing the **IoT-23** network traffic dataset (**325,309,946 flows** across 23 captures) using **MongoDB**, **DuckDB**, **Neo4j**, **Redis**, **XGBoost**, and a **Streamlit** dashboard.

---

## Project Structure

```text
.
├── config.py                        # Central config (paths, MongoDB, Neo4j, Redis, Zeek columns, indexes)
├── docker-compose.yml               # Docker services: mongo:7, neo4j:5, redis:7
├── requirements.txt                 # Python dependencies
├── run_all.sh                       # End-to-end MongoDB pipeline runner (Linux/macOS)
├── run_full_load.ps1                # Resumable 325M-row MongoDB load script (Windows PowerShell)
│
├── input/                           # Raw IoT-23 dataset directory (place extracted captures here)
│
├── src/
│   ├── MongoDB/
│   │   ├── 01_ingest.py             # Parse Zeek conn.log.labeled in 200k-row chunks + provenance
│   │   ├── 02_clean.py              # Clean, validate IPs/ports, compute quality & SHA-256 reports
│   │   ├── 03_mongo_load.py         # Idempotent batch load into iot23.flows + secondary indexes
│   │   ├── 04_mongo_queries.py      # 10 analytical MongoDB aggregation pipelines
│   │   ├── 04b_dump_scanners.py     # Export scanners_result collection to JSON
│   │   ├── 05_export_samples.py     # DuckDB export -> outputs/{Neo4j,Redis,XG-BOOST,MongoDB}
│   │   ├── conftest.py              # Helper/fixtures for loading numbered scripts
│   │   └── generate_sample.py       # Synthetic Zeek data generator for offline testing
│   ├── Neo4j/
│   │   ├── neo4j_load.py            # Load outputs/Neo4j/host_edges.csv into Neo4j (:Host)-[:COMM]->(:Host)
│   │   └── export_mongo_to_neo4j.py # Export Host nodes & edges from MongoDB -> outputs/Neo4j/
│   ├── Redis/
│   │   └── redis_load.py            # Load minute counters, top hosts & flows:stream -> Redis
│   ├── XG-BOOST/
│   │   ├── export_train_data.py     # Balanced dataset extraction from MongoDB -> outputs/XG-BOOST/
│   │   └── train_and_evaluate.py    # Train and evaluate XGBoost IDS classifier
│   └── dashboard/
│       └── dashboard.py             # Streamlit analytics dashboard (Redis + Neo4j)
│
├── outputs/
│   ├── MongoDB/                     # manifest.json, quality/, provenance/, mongo_queries/, benchmarks/
│   ├── Neo4j/                       # edges.csv, nodes.csv, host_edges.csv/.parquet, host_stats.parquet
│   ├── Redis/                       # minute_counts.csv/.parquet
│   └── XG-BOOST/                    # flows_sample.parquet, iot23_balanced.csv, model & plots
│
├── benchmarks/
│   ├── bench_mongodb.py             # MongoDB COLLSCAN vs IXSCAN & load benchmark
│   ├── bench_neo4j.py               # Neo4j query & traversal benchmark
│   ├── bench_redis.py               # Redis latency, pipeline throughput & Stream benchmark
│   ├── bench_xgboost.py             # XGBoost inference/evaluation benchmark
│   ├── common.py                    # Shared benchmark timing & recording utilities
│   ├── make_report.py               # Generate markdown benchmark summary
│   └── run_all.py                   # Run all benchmarks together
│
├── docs/
│   └── CONTRAT_DONNEES.md           # Data contract & schema for all consumers
└── reports/
    ├── RAPPORT_FINAL.pdf            # Final compiled LaTeX technical report
    ├── RAPPORT_FINAL.tex            # LaTeX source of the technical report
    ├── REPORT_SECTION_P1.md         # Part 1 summary
    └── quality_report.md            # Summary of all 23 captures
```

---

## 1. Download the IoT-23 Dataset (~8.7 GB) into `input/`

> **Important:** Do **not** use pre-processed Kaggle CSVs. The pipeline starts from the official raw Zeek `conn.log.labeled` files from Stratosphere IPS.

- **Official dataset page:** <https://www.stratosphereips.org/datasets-iot23>
- **Direct archive download (`iot_23_datasets_small.tar.gz`, ~8.73 GiB):**
  <https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/iot_23_datasets_small.tar.gz>
- **Expected SHA-256:** `44EE6B64CD311D116A06D0E22838BF39018BFC631B5D9CD7BA1B53DF5800E3E0`

Download and extract into `input/`:

```bash
mkdir -p input
curl -L -C - -o iot_23_datasets_small.tar.gz \
  https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/iot_23_datasets_small.tar.gz
tar -xzf iot_23_datasets_small.tar.gz -C input
```

*(For quick offline testing without downloading the 8.7 GB archive, you can generate synthetic Zeek logs with `python src/MongoDB/generate_sample.py --rows 20000`.)*

---

## 2. Environment & Docker Setup

### Python Virtual Environment

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

### Start Docker Services (MongoDB, Neo4j, Redis)

```bash
docker compose up -d
docker compose ps
```

Default service endpoints (configured in `config.py` and `docker-compose.yml`):

| Service | Port(s) | Credentials / DB |
|---|---|---|
| **MongoDB 7** | `27017` | `mongodb://localhost:27017` / DB: `iot23` |
| **Neo4j 5** | `7474` (HTTP), `7687` (Bolt) | `neo4j` / `iot23password` |
| **Redis 7** | `6379` | `localhost:6379` (AOF enabled) |

---

## 3. Run the Full Pipeline

### Step 1 — Ingest, Clean & Load into MongoDB

```bash
# 1. Ingest raw Zeek conn.log.labeled from input/ -> data/interim/*.parquet
python src/MongoDB/01_ingest.py

# 2. Clean, validate & generate quality + SHA-256 provenance reports -> data/clean/*.parquet
python src/MongoDB/02_clean.py

# 3. Load clean flows into MongoDB (iot23.flows) and build indexes
python src/MongoDB/03_mongo_load.py --drop

# 4. Run 10 MongoDB aggregation queries
python src/MongoDB/04_mongo_queries.py

# 5. Export compact datasets with DuckDB -> outputs/{Neo4j,Redis,XG-BOOST,MongoDB}
python src/MongoDB/05_export_samples.py
```

*(For loading all 325M flows on constrained RAM, use `--no-indexes --skip-done` followed by `--indexes-only`, or run `run_full_load.ps1` on Windows.)*

### Step 2 — Fill Neo4j (Graph)

Load the DuckDB-aggregated graph (`outputs/Neo4j/host_edges.csv`) into Neo4j (`(:Host)-[:COMM]->(:Host)` used by the dashboard):

```bash
python src/Neo4j/neo4j_load.py --drop
```

*(Optional: to export the full un-filtered host graph directly from MongoDB to `outputs/Neo4j/nodes.csv` and `edges.csv`, run `python src/Neo4j/export_mongo_to_neo4j.py`.)*

### Step 3 — Fill Redis (Counters & Stream)

Loads per-minute counters (`cnt:min:*`), top source hosts (`top:src`, `top:src:mal`), and replays flows into the `flows:stream` Redis Stream:

```bash
python src/Redis/redis_load.py
```

### Step 4 — Create the XGBoost Dataset

There are two ways to generate the ML dataset in `outputs/XG-BOOST/`:

1. **Balanced CSV from MongoDB** (used by `train_and_evaluate.py` — samples up to 50,000 Benign and 50,000 Malicious flows per scenario from `iot23.flows`):

   ```bash
   python src/XG-BOOST/export_train_data.py
   ```

   *(Produces `outputs/XG-BOOST/iot23_balanced.csv`.)*

2. **Stratified Parquet sample from DuckDB** (already generated in Step 1 by `05_export_samples.py` — 665,097 flows with `sample_weight` in `outputs/XG-BOOST/flows_sample.parquet`):

   ```bash
   python src/MongoDB/05_export_samples.py
   ```

### Step 5 — Train & Evaluate XGBoost

Runs 5-fold `GroupKFold` cross-validation (grouped by `scenario` to prevent data leakage) on `outputs/XG-BOOST/iot23_balanced.csv`:

```bash
python src/XG-BOOST/train_and_evaluate.py
```

### Step 6 — Launch the Streamlit Dashboard

```bash
streamlit run src/dashboard/dashboard.py
```

### Step 7 — Run Benchmarks

```bash
# Run all benchmarks (MongoDB, Redis, Neo4j,XG-BOOST)
python benchmarks/run_all.py

# Or run individually:
python benchmarks/bench_mongodb.py --rows 200000
python benchmarks/bench_redis.py
python benchmarks/bench_neo4j.py
python benchmarks/bench_xgboost.py
```

---

## Key Design Choices & Documentation

- **Zeek mixed separator:** The last three columns (`tunnel_parents`, `label`, `detailed-label`) are space-separated rather than tab-separated; `01_ingest.py` parses them with `r"\t|\s{3,}"` and normalizes dots (`id.orig_h` $\rightarrow$ `id_orig_h`).
- **Missing values:** `-` and `(empty)` become `null` (no arbitrary `0` imputation, preserving the distinction between "0 bytes" and "no response / `S0` scan").
- **Idempotent loading:** `_id = scenario:uid` ensures re-running `03_mongo_load.py` never creates duplicate documents.
- **Data contract & final report:** See [docs/CONTRAT_DONNEES.md](docs/CONTRAT_DONNEES.md) and [reports/RAPPORT_FINAL.pdf](reports/RAPPORT_FINAL.pdf).
