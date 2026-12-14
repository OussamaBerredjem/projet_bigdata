import sys
from pathlib import Path
from typing import Any

import pandas as pd
import redis
import streamlit as st
from neo4j import GraphDatabase

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config

st.set_page_config(page_title="IoT-23 dashboard", layout="wide")

R = redis.Redis(host=config.REDIS_HOST, port=config.REDIS_PORT, decode_responses=True)
NEO_URI = config.NEO4J_URI
NEO_USER = config.NEO4J_USER
NEO_PASS = config.NEO4J_PASSWORD


@st.cache_data(ttl=300)
def load_counters() -> Any:
    keys: list[str] = list(R.scan_iter(match="cnt:min:*", count=10000))
    pipe = R.pipeline(transaction=False)
    for k in keys:
        pipe.hgetall(k)
    vals: list[Any] = pipe.execute()
    rows = []
    for k, h in zip(keys, vals):
        _, _, scenario, ts = k.split(":", 3)
        rows.append({
            "scenario": scenario,
            "ts_minute": ts,
            "flows": int(h.get("flows", 0)),
            "malicious_flows": int(h.get("malicious_flows", 0)),
            "total_bytes": int(h.get("total_bytes", 0)),
        })
    d: Any = pd.DataFrame(rows)
    d["ts_minute"] = pd.to_datetime(d["ts_minute"], utc=True, errors="coerce")
    return d


@st.cache_data(ttl=300)
def neo_query(q: str) -> Any:
    driver = GraphDatabase.driver(NEO_URI, auth=(NEO_USER, NEO_PASS))
    try:
        with driver.session() as s:
            return pd.DataFrame([dict(rec) for rec in s.run(q)])  # type: ignore[arg-type]
    finally:
        driver.close()


def neo_count(q: str) -> int:
    d: Any = neo_query(q)
    return int(d["n"].iloc[0])


st.title("IoT-23 analytics platform")

# ---- KPIs ----
mem: Any = R.info("memory")
c1, c2, c3, c4 = st.columns(4)
c1.metric("Redis keys", f"{R.dbsize():,}")
c2.metric("Stream length", f"{R.xlen('flows:stream'):,}")
c3.metric("Redis memory", str(mem.get("used_memory_human", "?")))
try:
    n_nodes = neo_count("MATCH (h:Host) RETURN count(h) AS n")
    n_rels = neo_count("MATCH ()-[r:COMM]->() RETURN count(r) AS n")
    c4.metric("Neo4j nodes / edges", f"{n_nodes:,} / {n_rels:,}")
except Exception as e:
    c4.metric("Neo4j", "unavailable")
    st.warning(f"Neo4j error: {e}")

df: Any = load_counters()

# ---- Per scenario ----
st.subheader("Flows per scenario")
per: Any = df.groupby("scenario")[["flows", "malicious_flows"]].sum()
per = per.sort_values("flows", ascending=False)
per["malicious_pct"] = (100 * per["malicious_flows"] / per["flows"]).round(1)
left, right = st.columns([2, 3])
left.dataframe(per, use_container_width=True)
right.bar_chart(per[["flows", "malicious_flows"]])

# ---- Time series ----
st.subheader("Flows per minute")
scenarios: list[str] = sorted(df["scenario"].unique().tolist())
sc = st.selectbox("Scenario", scenarios)
ts: Any = df[df["scenario"] == sc].sort_values("ts_minute")
ts = ts.set_index("ts_minute")[["flows", "malicious_flows"]]
st.line_chart(ts)

# ---- Top hosts (Redis) ----
st.subheader("Top source hosts (Redis sorted sets, sample)")
a, b = st.columns(2)
top_all: Any = R.zrevrange("top:src", 0, 9, withscores=True)
top_mal: Any = R.zrevrange("top:src:mal", 0, 9, withscores=True)
a.write("All flows")
a.dataframe(pd.DataFrame(top_all, columns=["host", "flows"]), use_container_width=True)
b.write("Malicious flows")
b.dataframe(pd.DataFrame(top_mal, columns=["host", "flows"]), use_container_width=True)

# ---- Neo4j ----
st.subheader("Most malicious communications (Neo4j)")
try:
    g: Any = neo_query(
        "MATCH (a:Host)-[r:COMM]->(b:Host) WHERE r.malicious_flows > 0 "
        "RETURN a.ip AS src, b.ip AS dst, r.scenario AS scenario, "
        "r.proto AS proto, r.malicious_flows AS malicious_flows "
        "ORDER BY malicious_flows DESC LIMIT 20"
    )
    st.dataframe(g, use_container_width=True)
except Exception as e:
    st.warning(f"Neo4j error: {e}")