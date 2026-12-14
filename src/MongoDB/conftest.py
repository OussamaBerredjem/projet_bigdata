"""conftest.py - aide pour importer les scripts dont le nom commence par un chiffre (01_ingest.py ...)"""
import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))


def load_script(filename):
    path = ROOT / "src" / "MongoDB" / filename
    if not path.exists():
        path = ROOT / filename
    spec = importlib.util.spec_from_file_location(filename.replace(".py", "").replace(".", "_"), path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="session")
def ingest():
    return load_script("01_ingest.py")


@pytest.fixture(scope="session")
def clean():
    return load_script("02_clean.py")


@pytest.fixture(scope="session")
def mongo_load():
    return load_script("03_mongo_load.py")


@pytest.fixture(scope="session")
def queries():
    return load_script("04_mongo_queries.py")
