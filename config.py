import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent

# dossiers de données
RAW_DIR = Path(os.getenv("IOT23_RAW_DIR", ROOT / "input"))          # fichiers originaux IoT-23
INTERIM_DIR = ROOT / "data" / "interim"                              # sortie de 01_ingest
CLEAN_DIR = ROOT / "data" / "clean"                                  # sortie de 02_clean (pour les autres)
OUTPUTS_DIR = ROOT / "outputs"                                   # sortie de 05_export_samples, neo4j, ml
OUTPUTS_XGBOOST_DIR = OUTPUTS_DIR / "XG-BOOST"
OUTPUTS_NEO4J_DIR = OUTPUTS_DIR / "Neo4j"
OUTPUTS_REDIS_DIR = OUTPUTS_DIR / "Redis"
OUTPUTS_MONGODB_DIR = OUTPUTS_DIR / "MongoDB"
EXPORTS_DIR = OUTPUTS_DIR                                            # alias rétrocompatible
REPORTS_DIR = OUTPUTS_MONGODB_DIR

# MongoDB (valeurs par defaut = celles du docker-compose.yml)
MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
MONGO_DB = os.getenv("MONGO_DB", "iot23")
COLL_FLOWS = "flows"
COLL_PROVENANCE = "provenance"
COLL_QUALITY = "quality_reports"

# Neo4j (valeurs par defaut = celles du docker-compose.yml)
NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "iot23password")

# Redis (valeurs par defaut = celles du docker-compose.yml)
REDIS_HOST = os.getenv("REDIS_HOST", "localhost")
REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))

# colonnes du conn.log.labeled de Zeek, avec les noms deja normalisés
# (on remplace "." par "_" parce que MongoDB n'aime pas les points dans les noms de champs)
ZEEK_COLUMNS = [
    "ts", "uid", "id_orig_h", "id_orig_p", "id_resp_h", "id_resp_p",
    "proto", "service", "duration", "orig_bytes", "resp_bytes", "conn_state",
    "local_orig", "local_resp", "missed_bytes", "history", "orig_pkts",
    "orig_ip_bytes", "resp_pkts", "resp_ip_bytes", "tunnel_parents",
    "label", "detailed_label",
]
# colonnes obligatoires: si elles manquent dans un fichier, on le refuse
REQUIRED_COLUMNS = ["ts", "uid", "id_orig_h", "id_orig_p", "id_resp_h", "id_resp_p", "proto", "label"]

# index MongoDB: (liste de champs, nom)
INDEXES = [
    ([("id_resp_h", 1)], "idx_resp_h"),
    ([("id_resp_p", 1)], "idx_resp_p"),
    ([("label", 1), ("ts", 1)], "idx_label_ts"),
    ([("scenario", 1), ("ts", 1)], "idx_scenario_ts"),
    ([("id_orig_h", 1), ("id_resp_h", 1)], "idx_pair_hosts"),
]


def get_db():
    """retourne la base MongoDB (on importe pymongo ici pour ne pas le forcer aux autres scripts)"""
    from pymongo import MongoClient
    client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=5000)
    return client[MONGO_DB]
