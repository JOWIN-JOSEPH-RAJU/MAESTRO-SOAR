"""Pluggable log source adapters so new custom datasets can plug in cleanly."""
from dataclasses import dataclass
from typing import Callable

from maestro.ingestion.apache_parser import parse_apache_combined
from maestro.ingestion.ocsf_mapper import apache_to_ocsf


@dataclass(frozen=True)
class SourceAdapter:
    name: str
    description: str
    parse: Callable[[str], dict]
    to_ocsf: Callable[[dict], dict]
    ocsf_class_uid: int


SOURCE_REGISTRY: dict[str, SourceAdapter] = {
    "apache_combined": SourceAdapter(
        name="apache_combined",
        description="Apache Combined HTTP access logs -> OCSF 1.5.0 HTTP Activity (4002)",
        parse=parse_apache_combined,
        to_ocsf=apache_to_ocsf,
        ocsf_class_uid=4002,
    ),
}


def register_source(adapter: SourceAdapter) -> None:
    """Register a custom dataset parser/mapper without modifying the pipeline."""
    SOURCE_REGISTRY[adapter.name] = adapter


def get_source_adapter(name: str) -> SourceAdapter:
    if name not in SOURCE_REGISTRY:
        available = ", ".join(sorted(SOURCE_REGISTRY))
        raise ValueError(f"Unknown source type '{name}'. Available: {available}")
    return SOURCE_REGISTRY[name]
