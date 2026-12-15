"""Bounded UTF-8 containers with explicit schemas and stable source positions."""

import csv
import io
import json
import math
from dataclasses import dataclass
from pathlib import PurePath
from typing import Iterator

from .models import InputFormat, NormalizationLimits, NormalizationSpec, SourceSchema


class ParseError(Exception):
    """An anticipated input defect with controlled, content-free diagnostics."""

    def __init__(self, category: str, message: str, field: str | None = None) -> None:
        super().__init__(message)
        self.category, self.field = category, field


@dataclass(frozen=True, slots=True)
class InputRow:
    position: int
    locator: str
    value: object = None
    error: ParseError | None = None


SUPPORTED = {
    SourceSchema.JOURNAL: (InputFormat.JSON_LINES,),
    SourceSchema.CONFIGURATION: (InputFormat.JSON, InputFormat.CSV),
    SourceSchema.LAB_REFERENCE: (InputFormat.CSV,),
    SourceSchema.EXTERNAL_CLAIMS: (InputFormat.JSON,),
}
CSV_HEADERS = {
    SourceSchema.CONFIGURATION: (
        {"control_id", "value", "value_type"},
        {"asset_id", "service", "timestamp", "value_scope", "context", "evidence_origin"},
    ),
    SourceSchema.LAB_REFERENCE: (
        {"reference_id", "basis", "outcome"},
        {"asset_id", "service", "timestamp", "username", "description", "evidence_origin"},
    ),
}


def resolve_format(spec: NormalizationSpec, original_filename: str, source_type: str) -> InputFormat:
    known = {".csv": InputFormat.CSV, ".json": InputFormat.JSON,
             ".jsonl": InputFormat.JSON_LINES, ".ndjson": InputFormat.JSON_LINES}
    extension = known.get(PurePath(original_filename).suffix.lower())
    if spec.input_format is not None and extension is not None and spec.input_format is not extension:
        raise ParseError("FormatConflict", "Declared format conflicts with original filename metadata.")
    selected = spec.input_format or extension
    if selected is None:
        raise ParseError("UnsupportedFormat", "An explicit supported format or recognized original extension is required.")
    if selected not in SUPPORTED[spec.source_schema]:
        raise ParseError("SchemaFormatConflict", "The selected schema does not support this container format.")
    if source_type in {schema.value for schema in SourceSchema} and source_type != spec.source_schema.value:
        raise ParseError("SchemaConflict", "The explicit schema conflicts with the registered schema tag.")
    return selected


def _object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _finite(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("nonfinite number")
    return number


def _constant(value: str) -> None:
    raise ValueError("nonstandard JSON constant")


def json_value(content: str, limits: NormalizationLimits) -> object:
    # Bound nesting before recursive JSON decoding, ignoring brackets in strings.
    depth, quoted, escaped = 0, False, False
    for char in content:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            if depth > limits.max_json_depth:
                raise ParseError("ResourceLimit", "JSON nesting exceeds the configured depth limit.")
        elif char in "]}":
            depth -= 1
    try:
        value = json.loads(content, object_pairs_hook=_object, parse_constant=_constant, parse_float=_finite)
    except (ValueError, RecursionError):
        raise ParseError("MalformedJSON", "JSON is malformed, contains duplicate keys, or nonfinite numbers.") from None
    pending, nodes = [value], 0
    while pending:
        item = pending.pop()
        nodes += 1
        if nodes > limits.max_json_nodes:
            raise ParseError("ResourceLimit", "JSON structure exceeds the configured node limit.")
        if isinstance(item, dict):
            pending.extend(item.keys())
            pending.extend(item.values())
        elif isinstance(item, list):
            pending.extend(item)
        elif isinstance(item, str) and len(item) > limits.max_field_chars:
            raise ParseError("ResourceLimit", "JSON text field exceeds the configured character limit.")
    return value


def read_rows(content: str, fmt: InputFormat, schema: SourceSchema, limits: NormalizationLimits) -> Iterator[InputRow]:
    if fmt is InputFormat.JSON_LINES:
        for position, line in enumerate(io.StringIO(content), 1):
            locator = f"line:{position}"
            try:
                if len(line.rstrip("\r\n")) > limits.max_record_chars:
                    raise ParseError("ResourceLimit", "JSON Lines record exceeds the configured character limit.")
                value = json_value(line, limits)
                yield InputRow(position, locator, value)
            except ParseError as error:
                yield InputRow(position, locator, error=error)
        return
    if fmt is InputFormat.JSON:
        document = json_value(content, limits)
        if schema is SourceSchema.CONFIGURATION:
            yield InputRow(1, "json:$", document)
            return
        if not isinstance(document, list):
            raise ParseError("InvalidDocument", "External claims require a JSON array of objects.")
        for index, value in enumerate(document):
            error = None
            if len(json.dumps(value, ensure_ascii=False)) > limits.max_record_chars:
                error = ParseError("ResourceLimit", "JSON item exceeds the configured character limit.")
            yield InputRow(index + 1, f"json:/" + str(index), value, error)
        return
    # csv.field_size_limit is process-global; restore it even on parser failures.
    previous_limit = csv.field_size_limit()
    csv.field_size_limit(limits.max_field_chars)
    try:
        reader = csv.reader(io.StringIO(content, newline=""), strict=True)
        try:
            header = next(reader)
        except StopIteration:
            raise ParseError("InvalidCSVHeader", "CSV requires an explicit header.") from None
        required, optional = CSV_HEADERS[schema]
        if len(header) != len(set(header)) or not required <= set(header) or not set(header) <= required | optional:
            raise ParseError("InvalidCSVHeader", "CSV headers must be unique and match the documented schema.")
        for position, values in enumerate(reader, 1):
            locator = f"csv:row:{position};end_line:{reader.line_num}"
            error = None
            if len(values) != len(header):
                error = ParseError("InvalidCSVRow", "CSV row has an unexpected field count.")
            elif sum(map(len, values)) > limits.max_record_chars:
                error = ParseError("ResourceLimit", "CSV row exceeds the configured character limit.")
            yield InputRow(position, locator, dict(zip(header, values)), error)
    except csv.Error:
        raise ParseError("InvalidCSVStructure", "CSV quoting, row boundaries, or field size is invalid; artifact parsing was discarded.") from None
    finally:
        csv.field_size_limit(previous_limit)
