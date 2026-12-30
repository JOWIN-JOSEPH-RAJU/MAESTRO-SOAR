"""Launch the MAESTRO SOC Analyst Web Dashboard."""
import argparse
from pathlib import Path

from maestro.config import DEFAULT_DB_PATH
from maestro.web.server import run_server

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Start MAESTRO SOC web dashboard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH)
    args = parser.parse_args()
    run_server(host=args.host, port=args.port, db_path=args.db)
