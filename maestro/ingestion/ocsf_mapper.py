"""Normalize parsed Apache Combined logs into OCSF 1.5.0 HTTP Activity (4002)."""
from datetime import datetime, timezone

OCSF_VERSION = "1.5.0"

HTTP_ACTIVITIES = {
    "CONNECT": 1,
    "DELETE": 2,
    "GET": 3,
    "HEAD": 4,
    "OPTIONS": 5,
    "POST": 6,
    "PUT": 7,
    "TRACE": 8,
}


def apache_to_ocsf(parsed):
    """Map a 'complete' or security-relevant 'partial' parsed record to OCSF 1.5.0."""
    parse_status = parsed.get("parse_status")
    if parse_status not in {"complete", "partial"}:
        raise ValueError(
            f"Parsed log entry status '{parse_status}' cannot be converted to OCSF format."
        )

    fields = parsed["fields"]
    if not fields.get("event_time"):
        raise ValueError("Event timestamp is missing. Cannot convert to OCSF format.")
    if fields.get("source_ip") is None:
        raise ValueError("Source IP is missing. Cannot convert to OCSF format.")

    timestamp = datetime.fromisoformat(fields["event_time"])
    if timestamp.utcoffset() is None:
        raise ValueError(
            "Event timestamp must include timezone information for OCSF conversion."
        )

    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    delta = timestamp.astimezone(timezone.utc) - epoch
    time_ms = delta.days * 86_400_000 + delta.seconds * 1_000 + delta.microseconds // 1_000

    method = fields.get("http_method")
    target = fields.get("request_target")
    version = fields.get("http_version")
    anomalies = list(parsed.get("anomalies") or [])

    request = {}
    unmapped = {
        "parse_status": parse_status,
    }
    if fields.get("request_line") is not None:
        unmapped["request_line"] = fields["request_line"]
    if anomalies:
        unmapped["anomalies"] = anomalies

    activity_name = None
    if method is None:
        # Empty or malformed/binary request lines (e.g., TLS ClientHello, 408 timeout).
        activity_id = 0
        activity_name = "Unknown" if "empty_request_line" in anomalies else "Malformed Request"
    elif method in HTTP_ACTIVITIES:
        activity_id = HTTP_ACTIVITIES[method]
        request["http_method"] = method
        if version is not None:
            request["version"] = version
    else:
        # Non-standard HTTP methods (PRI, PATCH, DEBUG, PURGE, random fuzzing)
        # violate the OCSF 1.5.0 http_method enum, so map as activity_id=99 (Other)
        # and preserve the raw method in activity_name + unmapped.
        activity_id = 99
        activity_name = method
        unmapped["http_method"] = method
        unmapped["non_standard_method"] = True
        if version is not None:
            request["version"] = version

    if target is not None:
        if target.startswith("/") and method != "CONNECT":
            path, separator, query = target.partition("?")
            url_obj = {"path": path}
            if separator:
                url_obj["query_string"] = query
            request["url"] = url_obj
        else:
            unmapped["request_target"] = target

    for source, destination in (
        ("referer", "referrer"),
        ("user_agent", "user_agent"),
    ):
        if fields.get(source) is not None:
            request[destination] = fields[source]

    response = {"code": fields["http_status"]}
    if fields.get("response_body_bytes") is not None:
        response["body_length"] = fields["response_body_bytes"]

    severity_id = 1 if anomalies else 0  # Informational bump for malformed/non-standard

    event = {
        "category_uid": 4,
        "class_uid": 4002,
        "activity_id": activity_id,
        "type_uid": 4002 * 100 + activity_id,
        "severity_id": severity_id,
        "time": time_ms,
        "metadata": {
            "version": OCSF_VERSION,
            "product": {
                "name": "Apache HTTP Server",
                "vendor_name": "Apache Software Foundation",
            },
        },
        "http_request": request,
        "http_response": response,
        "src_endpoint": {"ip": fields["source_ip"]},
        "raw_data": parsed["raw"],
    }

    if activity_name is not None:
        event["activity_name"] = activity_name

    for name in ("remote_identity", "authenticated_user"):
        if fields.get(name) is not None:
            unmapped[name] = fields[name]

    event["unmapped"] = unmapped
    return event


# Backwards-compatible alias for earlier code name.
apache_to_ocvsf = apache_to_ocsf
