import io
import json
import math
from pathlib import Path

import yaml

MAX_INPUT_BYTES = 10 * 1024 * 1024
MAX_EVENTS = 5000
MAX_NESTING = 64


class _UniqueRuleLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        self._depth = getattr(self, "_depth", 0) + 1
        try:
            if self._depth > MAX_NESTING:
                raise yaml.constructor.ConstructorError(None, None, "rule nesting exceeds 64 levels", self.peek_event().start_mark)
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1

    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str):
                raise yaml.constructor.ConstructorError(None, None, "rule keys must be strings", key_node.start_mark)
            if key in result:
                raise yaml.constructor.ConstructorError(None, None, f"duplicate key {key!r}", key_node.start_mark)
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def read_input(path: Path) -> bytes:
    with path.open("rb") as stream:
        raw = stream.read(MAX_INPUT_BYTES + 1)
    if len(raw) > MAX_INPUT_BYTES:
        raise ValueError(f"{path}: input exceeds the 10 MiB lab limit")
    return raw


def _reject_constant(value: str):
    raise ValueError(f"non-finite JSON number {value!r} is not allowed")


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        _reject_constant(value)
    return number


def _json_data(text: str):
    try:
        data = json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_reject_constant, parse_float=_finite_float)
    except RecursionError as error:
        raise ValueError("JSON nesting exceeds the safe parsing limit") from error
    pending = [(data, 0)]
    while pending:
        value, depth = pending.pop()
        if depth > MAX_NESTING:
            raise ValueError("JSON nesting exceeds 64 levels")
        if isinstance(value, dict):
            pending.extend((item, depth + 1) for item in value.values())
        elif isinstance(value, list):
            pending.extend((item, depth + 1) for item in value)
    return data


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r} in JSON")
        result[key] = value
    return result


def parse_labels(text: str, path: Path, event_ids: set[str]) -> dict[str, dict]:
    try:
        labels = _json_data(text)
    except json.JSONDecodeError as error:
        raise ValueError(
            f"{path}: line {error.lineno}, column {error.colno}: invalid JSON: {error.msg}"
        ) from error
    except ValueError as error:
        raise ValueError(f"{path}: {error}") from error

    if not isinstance(labels, dict):
        raise ValueError(f"{path}: labels must be a JSON object keyed by event_id")

    for event_id, label in labels.items():
        if event_id not in event_ids:
            raise ValueError(f"{path}: label event_id {event_id!r} not found in events")
        if not isinstance(label, dict):
            raise ValueError(f"{path}: {event_id}: label must be a JSON object")
        if not isinstance(label.get("expected_positive"), bool):
            raise ValueError(f"{path}: {event_id}: expected_positive must be a boolean")
        for field in ("source", "rationale"):
            value = label.get(field)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{path}: {event_id}: {field} must be a non-empty string")

    return labels


def parse_rule(text: str, path: Path) -> dict:
    try:
        rule = yaml.load(text, Loader=_UniqueRuleLoader)
    except yaml.YAMLError as error:
        location = str(path)
        mark = getattr(error, "problem_mark", None)
        if mark is not None:
            location += f": line {mark.line + 1}, column {mark.column + 1}"
        problem = getattr(error, "problem", None) or "cannot parse rule document"
        raise ValueError(f"{location}: invalid YAML: {problem}") from error

    if not isinstance(rule, dict):
        raise ValueError(f"{path}: rule must be a YAML mapping")
    for field in ("title", "id"):
        value = rule.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{path}: {field} must be a non-empty string")
    for field in ("logsource", "detection"):
        value = rule.get(field)
        if not isinstance(value, dict) or not value:
            raise ValueError(f"{path}: {field} must be a non-empty mapping")
    condition = rule["detection"].get("condition")
    if not isinstance(condition, str) or not condition.strip():
        raise ValueError(f"{path}: detection.condition must be a non-empty string")

    return rule


def parse_events(text: str, path: Path) -> list[dict]:
    events = []
    seen_ids = {}

    with io.StringIO(text, newline=None) as log_file:
        for line_number, line in enumerate(log_file, start=1):
            if not line.strip():
                continue

            location = f"{path}: line {line_number}"
            try:
                data = _json_data(line)
            except json.JSONDecodeError as error:
                raise ValueError(f"{location}: invalid JSON: {error.msg}") from error
            except ValueError as error:
                raise ValueError(f"{location}: {error}") from error

            if not isinstance(data, dict):
                raise ValueError(f"{location}: each event must be a JSON object")

            event_id = data.get("event_id")
            if not isinstance(event_id, str) or not event_id.strip():
                raise ValueError(f"{location}: event_id must be a non-empty string")
            if event_id in seen_ids:
                raise ValueError(
                    f"{location}: duplicate event_id {event_id!r}; "
                    f"first seen on line {seen_ids[event_id]}"
                )

            seen_ids[event_id] = line_number
            events.append({"source_line": line_number, "data": data})
            if len(events) > MAX_EVENTS:
                raise ValueError(f"{path}: input exceeds the {MAX_EVENTS} event lab limit")

    return events


def load_rule(path: Path) -> dict:
    return parse_rule(read_input(path).decode("utf-8-sig"), path)


def load_events(path: Path) -> list[dict]:
    return parse_events(read_input(path).decode("utf-8-sig"), path)


def load_labels(path: Path | None, event_ids: set[str]) -> dict[str, dict]:
    if path is None:
        return {}
    return parse_labels(read_input(path).decode("utf-8-sig"), path, event_ids)
