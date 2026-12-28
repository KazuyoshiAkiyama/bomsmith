import os
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
BOMSMITH = pathlib.Path(os.environ.get("BOMSMITH", ROOT / "target/release/bomsmith"))
TIME_OF_RUN = "2026-01-01T00:00:00Z"
os.environ["SOURCE_DATE_EPOCH"] = "1767225600"
