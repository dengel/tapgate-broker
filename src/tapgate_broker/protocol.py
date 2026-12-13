import json

from .policy import Policy


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate field")
    return result


def parse_request(raw: str, policy: Policy) -> str:
    """Return the only client-selected value after checking the entire envelope."""
    if type(raw) is not str or len(raw) > 4096:
        raise ValueError("invalid request")
    try:
        data = json.loads(raw, object_pairs_hook=_unique)
    except RecursionError as exc:
        raise ValueError("excessive nesting") from exc
    if not isinstance(data, dict) or set(data) != {
        "version", "operation", "repository", "ref", "new_oid"
    }:
        raise ValueError("invalid fields")
    if (type(data["version"]) is not int or data["version"] != 1
            or data["operation"] != "git.push"
            or data["repository"] != policy.repository or data["ref"] != policy.ref
            or not isinstance(data["new_oid"], str)
            or not policy.valid_oid(data["new_oid"])):
        raise ValueError("invalid push")
    return data["new_oid"]
