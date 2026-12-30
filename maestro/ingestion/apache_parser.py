"""Apache Combined Log parser that preserves malformed/TLS probe security signals."""
from datetime import datetime
from ipaddress import ip_address
import json
import re

QUOTED = r'"(?:[^"\\\r\n]|\\[^\r\n])*"'

APACHE_COMBINED = re.compile(
    rf"(?P<client>\S+) "
    rf"(?P<ident>\S+) "
    rf"(?P<user>\S+) "
    rf"\[(?P<timestamp>[^\]\r\n]+)\] "
    rf"(?P<request>{QUOTED}) "
    rf"(?P<status>[0-9]{{3}}) "
    rf"(?P<body_bytes>[0-9]+|-) "
    rf"(?P<referer>{QUOTED}) "
    rf"(?P<user_agent>{QUOTED})"
)

REQUEST_LINE = re.compile(
    r"(?P<method>\S+) (?P<target>\S+) "
    r"HTTP/(?P<version>[0-9]+\.[0-9]+)"
)

MONTHS = {
    name: number
    for number, name in enumerate(
        [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun",
            "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ],
        start=1,
    )
}

STANDARD_HTTP_METHODS = frozenset(
    {"OPTIONS", "GET", "HEAD", "POST", "PUT", "DELETE", "TRACE", "CONNECT"}
)


def _missing(value):
    return None if value == "-" else value


def _quoted_value(value):
    return _missing(value[1:-1])


def parse_timestamp(value):
    day, month, remainder = value.split("/", 2)
    numeric = f"{day}/{MONTHS[month]:02d}/{remainder}"
    return datetime.strptime(numeric, "%d/%m/%Y:%H:%M:%S %z").isoformat()


def _detect_request_anomaly(raw_request):
    if raw_request is None:
        return "empty_request_line"
    lowered = raw_request.lower()
    if lowered.startswith("\\x16\\x03"):
        return "tls_on_http_port"
    if "\\x" in lowered:
        return "binary_or_escaped_request_line"
    return "malformed_request_line"


def parse_apache_combined(line):
    """Parse an Apache Combined log line into structured fields and anomalies.

    Statuses:
    - 'complete': Envelope and HTTP request line parsed cleanly.
    - 'partial': Envelope (IP/time/status) parsed cleanly, but the request line
      is empty (e.g., 408 timeout) or malformed/binary (e.g., TLS probe).
      These are security-relevant signals and can still be mapped to OCSF.
    - 'failed': Line does not match Apache Combined format or lacks a valid
      timestamp/status/IP needed for downstream correlation.
    """
    raw = line.rstrip("\r\n")
    result = {
        "parser": "apache_combined",
        "parser_version": "1.1",
        "raw": raw,
        "parse_status": "failed",
        "errors": [],
        "anomalies": [],
        "fields": {},
    }

    match = APACHE_COMBINED.fullmatch(raw)
    if not match:
        result["errors"].append({
            "field": "record",
            "reason": "Record does not match Apache Combined structure",
        })
        return result

    values = match.groupdict()
    fields = result["fields"]
    fatal_error = False

    fields["client_address"] = values["client"]
    fields["remote_identity"] = _missing(values["ident"])
    fields["authenticated_user"] = _missing(values["user"])
    fields["request_line"] = _quoted_value(values["request"])
    fields["referer"] = _quoted_value(values["referer"])
    fields["user_agent"] = _quoted_value(values["user_agent"])

    try:
        fields["source_ip"] = str(ip_address(values["client"]))
    except ValueError:
        fields["source_ip"] = None
        result["errors"].append({
            "field": "source_ip",
            "reason": "Client address is not a valid IPv4 or IPv6 address",
        })
        fatal_error = True

    try:
        fields["event_time"] = parse_timestamp(values["timestamp"])
    except (ValueError, KeyError):
        result["errors"].append({
            "field": "event_time",
            "reason": "Invalid timestamp",
        })
        fatal_error = True

    status = int(values["status"])
    fields["http_status"] = status
    if not 100 <= status <= 599:
        result["errors"].append({
            "field": "http_status",
            "reason": "Status outside expected HTTP range",
        })
        fatal_error = True

    fields["response_body_bytes"] = (
        None if values["body_bytes"] == "-" else int(values["body_bytes"])
    )

    request_line = fields["request_line"]
    if request_line is None:
        fields["http_method"] = None
        fields["request_target"] = None
        fields["http_version"] = None
        result["anomalies"].append(_detect_request_anomaly(None))
        result["errors"].append({
            "field": "request_line",
            "reason": "Empty request line",
        })
    else:
        req_match = REQUEST_LINE.fullmatch(request_line)
        if req_match:
            method = req_match["method"]
            fields["http_method"] = method
            fields["request_target"] = req_match["target"]
            fields["http_version"] = req_match["version"]
            if method not in STANDARD_HTTP_METHODS:
                result["anomalies"].append("non_standard_http_method")
        else:
            fields["http_method"] = None
            fields["request_target"] = None
            fields["http_version"] = None
            result["anomalies"].append(_detect_request_anomaly(request_line))
            result["errors"].append({
                "field": "request_line",
                "reason": "Request line could not be decomposed",
            })

    if fatal_error:
        result["parse_status"] = "failed"
    elif result["errors"]:
        result["parse_status"] = "partial"
    else:
        result["parse_status"] = "complete"

    return result


if __name__ == "__main__":
    sample = (
        '187.17.224.139 - - [25/May/2026:06:39:34 +0530] '
        '"GET / HTTP/1.0" 301 547 "-" '
        '"ivre-masscan/1.3 https://github.com/robertdavidgraham/"'
    )
    print(json.dumps(parse_apache_combined(sample), indent=2))
