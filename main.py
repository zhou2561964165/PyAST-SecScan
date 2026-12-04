"""PyAST-SecScan 启动入口：python main.py"""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from pyast_secscan.app import run  # noqa: E402

if __name__ == "__main__":
    sys.exit(run(PROJECT_ROOT))
