"""Validate normalized events against OCSF 1.5.0 HTTP Activity (4002) schema and rules."""
from ipaddress import ip_address
import json
from pathlib import Path

from jsonschema import FormatChecker
from jsonschema.validators import validator_for
from referencing import Registry

VERSION = "1.5.0"
METHOD_IDS = {
    "CONNECT": 1,
    "DELETE": 2,
    "GET": 3,
    "HEAD": 4,
    "OPTIONS": 5,
    "POST": 6,
    "PUT": 7,
    "TRACE": 8,
}


class HTTPActivityValidator:
    def __init__(self, schema_path):
        with Path(schema_path).open("r", encoding="utf-8") as handle:
            schema = json.load(handle)

        if (
            not isinstance(schema, dict)
            or "properties" not in schema
            or "$schema" not in schema
        ):
            raise ValueError("Invalid JSON schema format.")

        validator_class = validator_for(schema)
        validator_class.check_schema(schema)
        self.validator = validator_class(
            schema, format_checker=FormatChecker(), registry=Registry()
        )

    def validate(self, event):
        errors = []

        def add_error(field, reason):
            errors.append({"field": field, "reason": reason})

        for error in self.validator.iter_errors(event):
            path = "$" + "".join(
                f"[{part}]" if isinstance(part, int) else f".{part}"
                for part in error.absolute_path
            )
            add_error(path, error.message)

        if isinstance(event, dict):
            def as_object(value):
                return value if isinstance(value, dict) else {}

            metadata = as_object(event.get("metadata"))
            if metadata.get("version") != VERSION:
                add_error("$.metadata.version", f"Expected version {VERSION}")

            if event.get("class_uid") != 4002:
                add_error(
                    "$.class_uid",
                    "This validator supports HTTP Activity (4002) only",
                )

            if event.get("category_uid") != 4:
                add_error(
                    "$.category_uid",
                    "HTTP Activity belongs to category 4",
                )

            activity_id = event.get("activity_id")
            if type(activity_id) is int:
                expected_type_uid = 4002 * 100 + activity_id
                if event.get("type_uid") != expected_type_uid:
                    add_error(
                        "$.type_uid",
                        f"Expected {expected_type_uid} for this activity",
                    )

            request = as_object(event.get("http_request"))
            method = request.get("http_method")
            if isinstance(method, str):
                expected_activity = METHOD_IDS.get(method, 99)
                if activity_id != expected_activity:
                    add_error(
                        "$.activity_id",
                        "Activity does not match the http method mapping",
                    )

            for endpoint_name in ("src_endpoint", "dst_endpoint"):
                endpoint = as_object(event.get(endpoint_name))
                ip = endpoint.get("ip")
                if ip is not None:
                    try:
                        if not isinstance(ip, str):
                            raise ValueError()
                        ip_address(ip)
                    except ValueError:
                        add_error(
                            f"$.{endpoint_name}.ip",
                            "Expected a valid IPv4 or IPv6 string",
                        )

            response = as_object(event.get("http_response"))
            code = response.get("code")
            if type(code) is int and not 100 <= code <= 599:
                add_error(
                    "$.http_response.code",
                    "Expected an HTTP status from 100 to 599",
                )

            for object_name in ("http_request", "http_response"):
                http_object = as_object(event.get(object_name))
                length = http_object.get("body_length")
                if type(length) is int and length < 0:
                    add_error(
                        f"$.{object_name}.body_length",
                        "Body length cannot be negative",
                    )

        return {
            "valid": not errors,
            "schema_version": VERSION,
            "class_uid": 4002,
            "errors": errors,
        }
