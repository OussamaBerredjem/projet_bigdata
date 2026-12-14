
import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, LiteralString, cast

import numpy as np
import pandas as pd
import redis
import streamlit as st
from neo4j import GraphDatabase


# ============================================================
# PROJECT CONFIGURATION
# ============================================================

ROOT = Path(__file__).resolve().parent.parent.parent

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402


REDIS_HOST = config.REDIS_HOST
REDIS_PORT = config.REDIS_PORT

NEO_URI = config.NEO4J_URI
NEO_USER = config.NEO4J_USER
NEO_PASS = config.NEO4J_PASSWORD

REPORTS_DIR = Path(config.REPORTS_DIR)
XGBOOST_DIR = Path(config.OUTPUTS_XGBOOST_DIR)
MONGODB_DIR = Path(config.OUTPUTS_MONGODB_DIR)

QUALITY_DIR = REPORTS_DIR / "quality"
BENCHMARKS_DIR = REPORTS_DIR / "benchmarks"


# ============================================================
# STREAMLIT CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="IoT-23 Dashboard",
    page_icon="📊",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.title("IoT-23 Big Data Dashboard")
st.caption("Monitoring, analytics, machine learning and data quality")


# ============================================================
# DATABASE CONNECTIONS
# ============================================================

R = redis.Redis(
    host=REDIS_HOST,
    port=REDIS_PORT,
    decode_responses=True,
)


# ============================================================
# GENERAL HELPERS
# ============================================================

def is_missing(value: Any) -> bool:
    """Check whether a value is missing."""

    if value is None:
        return True

    try:
        result = pd.isna(value)
    except (TypeError, ValueError):
        return False

    if isinstance(result, (bool, np.bool_)):
        return bool(result)

    return False


def safe_int(value: Any) -> int:
    """Safely convert a value to int."""

    if isinstance(value, pd.DataFrame):
        if value.empty:
            return 0
        value = value.iat[0, 0]

    elif isinstance(value, pd.Series):
        if value.empty:
            return 0
        value = value.iloc[0]

    if is_missing(value):
        return 0

    try:
        if isinstance(value, bytes):
            value = value.decode("utf-8")

        return int(float(value))

    except (TypeError, ValueError, OverflowError, UnicodeDecodeError):
        return 0


def safe_float(value: Any) -> float:
    """Safely convert a value to float."""

    if isinstance(value, pd.DataFrame):
        if value.empty:
            return 0.0
        value = value.iat[0, 0]

    elif isinstance(value, pd.Series):
        if value.empty:
            return 0.0
        value = value.iloc[0]

    if is_missing(value):
        return 0.0

    try:
        if isinstance(value, bytes):
            value = value.decode("utf-8")

        return float(value)

    except (TypeError, ValueError, OverflowError, UnicodeDecodeError):
        return 0.0


def safe_string(
    value: Any,
    default: str = "Unknown",
) -> str:
    """Safely convert a value to string."""

    if is_missing(value):
        return default

    if isinstance(value, bytes):
        try:
            return value.decode("utf-8")
        except UnicodeDecodeError:
            return default

    return str(value)


def get_series(
    df: pd.DataFrame,
    column: str,
) -> pd.Series:
    """
    Return a Series for a column.

    Handles missing and duplicated column names.
    """

    position = next(
        (
            index
            for index, name in enumerate(df.columns)
            if name == column
        ),
        -1,
    )

    if position == -1:
        return pd.Series(dtype="object")

    return df.iloc[:, position]


def numeric_array(values: Any) -> np.ndarray:
    """
    Convert values into a NumPy float array.

    Avoids pandas fillna(), to_numpy() and pd.to_numeric()
    type inference problems.
    """

    if isinstance(values, pd.DataFrame):
        if values.empty:
            raw_values: list[Any] = []
        else:
            raw_values = values.iloc[:, 0].tolist()

    elif isinstance(values, pd.Series):
        raw_values = values.tolist()

    elif isinstance(values, np.ndarray):
        raw_values = values.reshape(-1).tolist()

    elif isinstance(values, (list, tuple)):
        raw_values = list(values)

    else:
        raw_values = [values]

    converted: list[float] = []

    for value in raw_values:
        try:
            if is_missing(value):
                converted.append(0.0)
            else:
                if isinstance(value, bytes):
                    value = value.decode("utf-8")

                converted.append(float(value))

        except (
            TypeError,
            ValueError,
            OverflowError,
            UnicodeDecodeError,
        ):
            converted.append(0.0)

    return np.asarray(converted, dtype=np.float64)


def numeric_sum(values: Any) -> float:
    """Calculate the sum of numeric values."""

    return float(np.sum(numeric_array(values)))


def dataframe_without_duplicate_columns(
    df: pd.DataFrame,
) -> pd.DataFrame:
    """
    Remove duplicate column names.

    Keeps the first occurrence of each column.
    Uses positional selection instead of the pandas
    duplicated() mask and avoids calling .copy().
    """

    seen: set[Any] = set()
    positions: list[int] = []

    for index, column in enumerate(df.columns):
        if column not in seen:
            seen.add(column)
            positions.append(index)

    selected = df.iloc[:, positions]

    return pd.DataFrame(selected)


def read_csv_safe(
    path: Path,
    **kwargs: Any,
) -> pd.DataFrame:
    """Read a CSV file safely."""

    if not path.exists():
        return pd.DataFrame()

    try:
        df = pd.read_csv(path, **kwargs)

        return dataframe_without_duplicate_columns(df)

    except (
        OSError,
        pd.errors.ParserError,
        ValueError,
    ) as error:
        st.warning(f"Could not read {path.name}: {error}")
        return pd.DataFrame()


def read_json_safe(path: Path) -> dict[str, Any]:
    """Read a JSON object safely."""

    if not path.exists():
        return {}

    try:
        with path.open("r", encoding="utf-8") as file:
            data = json.load(file)

        if isinstance(data, dict):
            return data

        return {"data": data}

    except (
        OSError,
        json.JSONDecodeError,
    ) as error:
        st.warning(f"Could not read {path.name}: {error}")
        return {}


def find_value(
    data: Mapping[Any, Any],
    keys: list[str],
    default: Any = 0,
) -> Any:
    """
    Return the first available key from a dictionary.

    Supports both string and bytes keys returned by Redis.
    """

    for key in keys:
        value = data.get(key)

        if value is None:
            value = data.get(key.encode("utf-8"))

        if value is not None:
            return value

    return default


# ============================================================
# REDIS
# ============================================================

def redis_is_available() -> bool:
    """Check Redis connection."""

    try:
        return R.ping()

    except redis.RedisError:
        return False


def get_redis_info() -> dict[str, Any]:
    """Get Redis server information."""

    try:
        return R.info()

    except redis.RedisError as error:
        st.error(f"Redis error: {error}")
        return {}


def get_top_hosts(
    key: str,
    limit: int = 10,
) -> pd.DataFrame:
    """Get the top hosts from a Redis sorted set."""

    try:
        results = R.zrevrange(
            key,
            0,
            limit - 1,
            withscores=True,
        )

        rows = [
            {
                "host": safe_string(host),
                "count": safe_float(score),
            }
            for host, score in results
        ]

        return pd.DataFrame(
            rows,
            columns=["host", "count"],
        )

    except redis.RedisError as error:
        st.warning(
            f"Could not load Redis sorted set {key}: {error}"
        )

        return pd.DataFrame(
            columns=["host", "count"]
        )


@st.cache_data(ttl=30)
def load_counters() -> pd.DataFrame:
    """
    Load minute counters from Redis.

    Expected Redis keys:
        cnt:min:*

    Expected fields:
        scenario
        ts_minute
        flows
        malicious_flows
        total_bytes
    """

    rows: list[dict[str, Any]] = []

    try:
        keys = list(
            R.scan_iter(match="cnt:min:*")
        )

        for key in keys:
            payload = R.hgetall(key)

            if not payload:
                continue

            parts = str(key).split(":")

            scenario_value = find_value(
                payload,
                ["scenario"],
                None,
            )

            if scenario_value is None:
                scenario_value = (
                    parts[-2]
                    if len(parts) >= 4
                    else "unknown"
                )

            timestamp = find_value(
                payload,
                ["ts_minute", "timestamp", "minute"],
                parts[-1] if parts else "",
            )

            rows.append(
                {
                    "scenario": safe_string(scenario_value),
                    "ts_minute": safe_string(timestamp),
                    "flows": safe_int(
                        find_value(
                            payload,
                            ["flows", "total_flows"],
                        )
                    ),
                    "malicious_flows": safe_int(
                        find_value(
                            payload,
                            ["malicious_flows", "malicious"],
                        )
                    ),
                    "total_bytes": safe_int(
                        find_value(
                            payload,
                            ["total_bytes", "bytes"],
                        )
                    ),
                }
            )

    except redis.RedisError as error:
        st.error(
            f"Could not load Redis counters: {error}"
        )

        return pd.DataFrame()

    columns = [
        "scenario",
        "ts_minute",
        "flows",
        "malicious_flows",
        "total_bytes",
    ]

    df = pd.DataFrame(
        rows,
        columns=columns,
    )

    if df.empty:
        return df

    for column in [
        "flows",
        "malicious_flows",
        "total_bytes",
    ]:
        df[column] = numeric_array(
            get_series(df, column)
        )

    return df


# ============================================================
# NEO4J
# ============================================================

@st.cache_data(ttl=300)
def neo_query(query: str) -> pd.DataFrame:
    """Execute a Neo4j query and return records as a DataFrame."""

    driver = GraphDatabase.driver(
        NEO_URI,
        auth=(NEO_USER, NEO_PASS),
    )

    try:
        with driver.session() as session:
            result = session.run(
                cast(LiteralString, query)
            )

            records = [
                dict(record)
                for record in result
            ]

        return pd.DataFrame(records)

    finally:
        driver.close()


@st.cache_data(ttl=300)
def neo_count(query: str) -> int:
    """Execute a Neo4j count query."""

    driver = GraphDatabase.driver(
        NEO_URI,
        auth=(NEO_USER, NEO_PASS),
    )

    try:
        with driver.session() as session:
            result = session.run(
                cast(LiteralString, query)
            )

            record = result.single()

            if record is None:
                return 0

            return safe_int(record["n"])

    finally:
        driver.close()


def neo4j_is_available() -> bool:
    """Check Neo4j connection."""

    try:
        neo_count("RETURN 1 AS n")
        return True

    except Exception:
        return False


# ============================================================
# DATA QUALITY REPORTS
# ============================================================

@st.cache_data(ttl=60)
def load_quality_summary() -> pd.DataFrame:
    """
    Load JSON quality reports.

    Supports common field aliases for input/output rows,
    dropped rows, benign rows, malicious rows and imbalance.
    """

    if not QUALITY_DIR.exists():
        return pd.DataFrame()

    rows: list[dict[str, Any]] = []

    for path in sorted(QUALITY_DIR.glob("*.json")):
        data = read_json_safe(path)

        if not data:
            continue

        scenario = find_value(
            data,
            ["scenario", "name", "dataset"],
            path.stem,
        )

        rows.append(
            {
                "scenario": safe_string(scenario),
                "rows_in": safe_int(
                    find_value(
                        data,
                        [
                            "rows_in",
                            "input_rows",
                            "initial_rows",
                            "total_rows",
                        ],
                    )
                ),
                "rows_out": safe_int(
                    find_value(
                        data,
                        [
                            "rows_out",
                            "output_rows",
                            "final_rows",
                            "kept_rows",
                        ],
                    )
                ),
                "rows_dropped": safe_int(
                    find_value(
                        data,
                        [
                            "rows_dropped",
                            "dropped_rows",
                            "removed_rows",
                        ],
                    )
                ),
                "benign": safe_int(
                    find_value(
                        data,
                        [
                            "benign",
                            "benign_rows",
                            "normal",
                        ],
                    )
                ),
                "malicious": safe_int(
                    find_value(
                        data,
                        [
                            "malicious",
                            "malicious_rows",
                            "attacks",
                        ],
                    )
                ),
                "imbalance_ratio": safe_float(
                    find_value(
                        data,
                        [
                            "imbalance_ratio",
                            "class_imbalance",
                            "imbalance",
                        ],
                    )
                ),
            }
        )

    columns = [
        "scenario",
        "rows_in",
        "rows_out",
        "rows_dropped",
        "benign",
        "malicious",
        "imbalance_ratio",
    ]

    df = pd.DataFrame(
        rows,
        columns=columns,
    )

    if df.empty:
        return df

    numeric_columns = [
        "rows_in",
        "rows_out",
        "rows_dropped",
        "benign",
        "malicious",
        "imbalance_ratio",
    ]

    for column in numeric_columns:
        df[column] = numeric_array(
            get_series(df, column)
        )

    return df


# ============================================================
# OVERVIEW TAB
# ============================================================

def show_overview() -> None:
    """Display Redis and Neo4j overview."""

    st.header("System Overview")

    redis_ok = redis_is_available()
    neo_ok = neo4j_is_available()

    col1, col2 = st.columns(2)

    with col1:
        st.metric(
            "Redis Status",
            "Connected" if redis_ok else "Disconnected",
        )

    with col2:
        st.metric(
            "Neo4j Status",
            "Connected" if neo_ok else "Disconnected",
        )

    st.divider()

    # --------------------------------------------------------
    # Redis metrics
    # --------------------------------------------------------

    st.subheader("Redis Metrics")

    if redis_ok:
        try:
            database_size = safe_int(
                R.dbsize()
            )

            stream_length = safe_int(
                R.xlen("flows:stream")
            )

            redis_info = get_redis_info()

            used_memory = safe_int(
                redis_info.get("used_memory")
            )

            memory_mb = used_memory / (1024 * 1024)

            c1, c2, c3 = st.columns(3)

            c1.metric(
                "Database Keys",
                f"{database_size:,}",
            )

            c2.metric(
                "Stream Length",
                f"{stream_length:,}",
            )

            c3.metric(
                "Used Memory",
                f"{memory_mb:.2f} MB",
            )

        except redis.RedisError as error:
            st.error(
                f"Redis metrics error: {error}"
            )

    else:
        st.warning("Redis is unavailable.")

    st.divider()

    # --------------------------------------------------------
    # Neo4j metrics
    # --------------------------------------------------------

    st.subheader("Neo4j Metrics")

    if neo_ok:
        try:
            host_count = neo_count(
                "MATCH (h:Host) RETURN count(h) AS n"
            )

            relationship_count = neo_count(
                "MATCH ()-[r:COMM]->() RETURN count(r) AS n"
            )

            c1, c2 = st.columns(2)

            c1.metric(
                "Hosts",
                f"{host_count:,}",
            )

            c2.metric(
                "Communication Relationships",
                f"{relationship_count:,}",
            )

        except Exception as error:
            st.error(
                f"Neo4j metrics error: {error}"
            )

    else:
        st.warning("Neo4j is unavailable.")

    st.divider()

    # --------------------------------------------------------
    # Redis counters
    # --------------------------------------------------------

    st.subheader("Traffic Counters")

    counters = load_counters()

    if counters.empty:
        st.info("No Redis counters found.")

    else:
        total_flows = numeric_sum(
            get_series(counters, "flows")
        )

        total_malicious = numeric_sum(
            get_series(counters, "malicious_flows")
        )

        total_bytes = numeric_sum(
            get_series(counters, "total_bytes")
        )

        c1, c2, c3 = st.columns(3)

        c1.metric(
            "Total Flows",
            f"{int(total_flows):,}",
        )

        c2.metric(
            "Malicious Flows",
            f"{int(total_malicious):,}",
        )

        c3.metric(
            "Total Bytes",
            f"{int(total_bytes):,}",
        )

        st.subheader("Counters by Scenario")

        scenario_rows: list[dict[str, Any]] = []

        for scenario, group in counters.groupby("scenario"):
            scenario_rows.append(
                {
                    "scenario": str(scenario),
                    "flows": numeric_sum(
                        get_series(group, "flows")
                    ),
                    "malicious_flows": numeric_sum(
                        get_series(group, "malicious_flows")
                    ),
                    "total_bytes": numeric_sum(
                        get_series(group, "total_bytes")
                    ),
                }
            )

        scenario_df = pd.DataFrame(
            scenario_rows
        )

        st.dataframe(
            scenario_df,
            use_container_width=True,
            hide_index=True,
        )

        if not scenario_df.empty:
            st.subheader("Flows per Scenario")

            chart_df = scenario_df.set_index(
                "scenario"
            )

            st.bar_chart(
                chart_df[
                    ["flows", "malicious_flows"]
                ]
            )

    st.divider()

    # --------------------------------------------------------
    # Top hosts
    # --------------------------------------------------------

    st.subheader("Top Source Hosts")

    top_hosts = get_top_hosts(
        "top:src"
    )

    if top_hosts.empty:
        st.info("No top source hosts available.")

    else:
        st.dataframe(
            top_hosts,
            use_container_width=True,
            hide_index=True,
        )

        st.bar_chart(
            top_hosts.set_index("host")[["count"]]
        )

    st.subheader("Top Malicious Source Hosts")

    malicious_hosts = get_top_hosts(
        "top:src:mal"
    )

    if malicious_hosts.empty:
        st.info(
            "No malicious source hosts available."
        )

    else:
        st.dataframe(
            malicious_hosts,
            use_container_width=True,
            hide_index=True,
        )

    st.divider()

    # --------------------------------------------------------
    # Neo4j communication data
    # --------------------------------------------------------

    st.subheader("Communication Relationships")

    if neo_ok:
        try:
            communications = neo_query(
                """
                MATCH (a:Host)-[r:COMM]->(b:Host)
                RETURN
                    properties(a) AS source,
                    properties(b) AS destination,
                    properties(r) AS communication
                LIMIT 100
                """
            )

            if communications.empty:
                st.info(
                    "No communication relationships found."
                )

            else:
                st.dataframe(
                    communications,
                    use_container_width=True,
                    hide_index=True,
                )

        except Exception as error:
            st.warning(
                f"Could not load communication data: {error}"
            )


# ============================================================
# XGBOOST EVALUATION TAB
# ============================================================

def show_xgboost() -> None:
    """Display XGBoost dataset and evaluation results."""

    st.header("XGBoost Evaluation")

    dataset_path = (
        XGBOOST_DIR / "iot23_balanced.csv"
    )

    plots_path = (
        XGBOOST_DIR / "xgboost_evaluation_plots.png"
    )

    alternative_plots_path = (
        ROOT
        / "benchmarks"
        / "results"
        / "xgboost"
        / "xgboost_evaluation_plots.png"
    )

    folds_path = (
        XGBOOST_DIR / "fold_results.csv"
    )

    report_path = (
        XGBOOST_DIR / "classification_report.txt"
    )

    # --------------------------------------------------------
    # Dataset
    # --------------------------------------------------------

    st.subheader("Balanced Dataset")

    if dataset_path.exists():
        dataset = read_csv_safe(
            dataset_path,
            nrows=100_000,
        )

        if dataset.empty:
            st.warning(
                "The balanced dataset is empty or could not be read."
            )

        else:
            c1, c2 = st.columns(2)

            c1.metric(
                "Loaded Rows",
                f"{len(dataset):,}",
            )

            c2.metric(
                "Number of Features",
                f"{len(dataset.columns):,}",
            )

            st.dataframe(
                dataset.head(20),
                use_container_width=True,
                hide_index=True,
            )

            target_candidates = [
                "label",
                "Label",
                "class",
                "Class",
                "target",
                "is_malicious",
            ]

            target_column = next(
                (
                    column
                    for column in target_candidates
                    if column in dataset.columns
                ),
                None,
            )

            if target_column is not None:
                st.subheader("Class Distribution")

                distribution = (
                    get_series(
                        dataset,
                        target_column,
                    )
                    .value_counts()
                    .rename_axis("class")
                    .reset_index(name="count")
                )

                st.dataframe(
                    distribution,
                    use_container_width=True,
                    hide_index=True,
                )

                st.bar_chart(
                    distribution.set_index("class")[["count"]]
                )

    else:
        st.info(
            f"Dataset not found: {dataset_path}"
        )

    st.divider()

    # --------------------------------------------------------
    # Evaluation plots
    # --------------------------------------------------------

    st.subheader("Evaluation Plots")

    selected_plots: Path | None = None

    if plots_path.exists():
        selected_plots = plots_path

    elif alternative_plots_path.exists():
        selected_plots = alternative_plots_path

    if selected_plots is not None:
        st.image(
            str(selected_plots),
            caption="XGBoost Evaluation",
            use_container_width=True,
        )

    else:
        st.info(
            "XGBoost evaluation plots were not found."
        )

    st.divider()

    # --------------------------------------------------------
    # Cross-validation results
    # --------------------------------------------------------

    st.subheader("Cross-Validation Results")

    folds = read_csv_safe(
        folds_path
    )

    if folds.empty:
        st.info(
            "No fold results found."
        )

    else:
        st.dataframe(
            folds,
            use_container_width=True,
            hide_index=True,
        )

        numeric_fold_columns = [
            column
            for column in folds.columns
            if column.lower() in {
                "accuracy",
                "precision",
                "recall",
                "f1",
                "f1_score",
                "auc",
                "roc_auc",
            }
        ]

        if numeric_fold_columns:
            chart_data = pd.DataFrame(
                {
                    column: numeric_array(
                        get_series(folds, column)
                    )
                    for column in numeric_fold_columns
                }
            )

            st.subheader("Fold Metrics")
            st.line_chart(chart_data)

    st.divider()

    # --------------------------------------------------------
    # Classification report
    # --------------------------------------------------------

    st.subheader("Classification Report")

    if report_path.exists():
        try:
            report_text = report_path.read_text(
                encoding="utf-8"
            )

            st.code(
                report_text,
                language="text",
            )

        except OSError as error:
            st.warning(
                f"Could not read classification report: {error}"
            )

    else:
        st.info(
            "Classification report not found."
        )


# ============================================================
# DATA QUALITY AND BENCHMARKS TAB
# ============================================================

def show_data_quality() -> None:
    """Display data quality reports and benchmark results."""

    st.header("Data Quality & Benchmarks")

    # --------------------------------------------------------
    # Quality reports
    # --------------------------------------------------------

    st.subheader("Data Quality Summary")

    quality_df = load_quality_summary()

    if quality_df.empty:
        st.info(
            "No quality reports found."
        )

    else:
        st.dataframe(
            quality_df,
            use_container_width=True,
            hide_index=True,
        )

        total_input = numeric_sum(
            get_series(quality_df, "rows_in")
        )

        total_output = numeric_sum(
            get_series(quality_df, "rows_out")
        )

        total_dropped = numeric_sum(
            get_series(quality_df, "rows_dropped")
        )

        total_benign = numeric_sum(
            get_series(quality_df, "benign")
        )

        total_malicious = numeric_sum(
            get_series(quality_df, "malicious")
        )

        c1, c2, c3 = st.columns(3)

        c1.metric(
            "Input Rows",
            f"{int(total_input):,}",
        )

        c2.metric(
            "Output Rows",
            f"{int(total_output):,}",
        )

        c3.metric(
            "Dropped Rows",
            f"{int(total_dropped):,}",
        )

        c1, c2 = st.columns(2)

        c1.metric(
            "Benign Rows",
            f"{int(total_benign):,}",
        )

        c2.metric(
            "Malicious Rows",
            f"{int(total_malicious):,}",
        )

        st.subheader("Rows by Scenario")

        chart_df = quality_df.set_index(
            "scenario"
        )

        st.bar_chart(
            chart_df[
                [
                    "rows_in",
                    "rows_out",
                    "rows_dropped",
                ]
            ]
        )

        st.subheader("Class Distribution")

        class_chart = quality_df[
            ["scenario", "benign", "malicious"]
        ].set_index("scenario")

        st.bar_chart(class_chart)

    st.divider()

    # --------------------------------------------------------
    # MongoDB manifest
    # --------------------------------------------------------

    st.subheader("MongoDB Dataset Manifest")

    manifest_path = (
        MONGODB_DIR / "manifest.json"
    )

    manifest = read_json_safe(
        manifest_path
    )

    if manifest:
        st.json(manifest)

    else:
        st.info(
            f"MongoDB manifest not found: {manifest_path}"
        )

    st.divider()

    # --------------------------------------------------------
    # MongoDB benchmark
    # --------------------------------------------------------

    st.subheader("MongoDB Benchmarks")

    mongo_benchmark_path = (
        BENCHMARKS_DIR / "mongo_bench.csv"
    )

    mongo_bench = read_csv_safe(
        mongo_benchmark_path
    )

    if mongo_bench.empty:
        st.info(
            "No MongoDB benchmark results found."
        )

    else:
        st.dataframe(
            mongo_bench,
            use_container_width=True,
            hide_index=True,
        )

        numeric_columns: list[str] = []

        for column in mongo_bench.columns:
            if column.lower() in {
                "time",
                "duration",
                "execution_time",
                "execution_time_ms",
                "time_ms",
                "throughput",
                "memory",
                "memory_mb",
                "rows",
                "documents",
            }:
                numeric_columns.append(column)

        if numeric_columns:
            benchmark_chart = pd.DataFrame(
                {
                    column: numeric_array(
                        get_series(mongo_bench, column)
                    )
                    for column in numeric_columns
                }
            )

            st.subheader(
                "MongoDB Benchmark Metrics"
            )

            st.line_chart(
                benchmark_chart
            )


# ============================================================
# SIDEBAR
# ============================================================

def show_sidebar() -> None:
    """Display dashboard sidebar."""

    with st.sidebar:
        st.title("IoT-23")

        st.caption(
            "Big Data Analytics Platform"
        )

        st.divider()

        st.markdown("### Components")

        redis_status = redis_is_available()
        neo_status = neo4j_is_available()

        st.write(
            "🟢 Redis"
            if redis_status
            else "🔴 Redis"
        )

        st.write(
            "🟢 Neo4j"
            if neo_status
            else "🔴 Neo4j"
        )

        st.divider()

        st.caption(
            "IoT-23 Big Data Project"
        )


# ============================================================
# MAIN APPLICATION
# ============================================================

def main() -> None:
    """Run the Streamlit dashboard."""

    show_sidebar()

    overview_tab, xgboost_tab, quality_tab = st.tabs(
        [
            "Overview",
            "XGBoost Evaluation",
            "Data Quality & Benchmarks",
        ]
    )

    with overview_tab:
        show_overview()

    with xgboost_tab:
        show_xgboost()

    with quality_tab:
        show_data_quality()


if __name__ == "__main__":
    main()
