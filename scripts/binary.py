import os
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
BOMSMITH = pathlib.Path(os.environ.get("BOMSMITH", ROOT / "target/release/bomsmith"))
