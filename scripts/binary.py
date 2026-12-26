import os
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
ORACLE = pathlib.Path(os.environ.get("ORACLE", ROOT / "formal/.lake/build/bin/oracle"))
