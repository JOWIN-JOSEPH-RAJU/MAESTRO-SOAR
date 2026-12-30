"""Compatibility wrapper — delegates to maestro.ingestion.pipeline."""
from maestro.ingestion.pipeline import main

if __name__ == "__main__":
    raise SystemExit(main())
