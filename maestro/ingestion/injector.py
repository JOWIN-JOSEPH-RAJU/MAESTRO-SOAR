"""Local file replay generator. Supports streaming (delayed) and batch modes."""
from dataclasses import dataclass
import math
from pathlib import Path
import time


@dataclass(frozen=True)
class LogRecord:
    source_path: str
    line_number: int
    raw: str
    source_type: str = "apache_combined"


def inject_logs(
    path,
    mode="batch",
    delay_seconds=0.0,
    max_lines=None,
    source_type="apache_combined",
):
    """Yield LogRecord objects on demand without loading the full file into memory."""
    if mode not in {"stream", "batch"}:
        raise ValueError("mode must be 'stream' or 'batch'")
    if not math.isfinite(delay_seconds) or delay_seconds < 0:
        raise ValueError("delay_seconds must be finite and nonnegative")
    if max_lines is not None and (type(max_lines) is not int or max_lines < 0):
        raise ValueError("max_lines must be None or a nonnegative integer")

    source = Path(path).resolve()
    with source.open("r", encoding="utf-8", errors="replace") as file:
        number = 0
        while max_lines is None or number < max_lines:
            raw = file.readline()
            if not raw:
                break
            number += 1
            if mode == "stream" and number > 1 and delay_seconds > 0:
                time.sleep(delay_seconds)
            yield LogRecord(
                source_path=str(source),
                line_number=number,
                raw=raw.rstrip("\r\n"),
                source_type=source_type,
            )
