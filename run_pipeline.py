"""CLI entry point for the MAESTRO ingestion & correlation pipeline."""
from maestro.ingestion.pipeline import main

if __name__ == "__main__":
    raise SystemExit(main())
