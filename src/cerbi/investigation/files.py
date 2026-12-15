"""Bounded JSON decoding and single-writer, no-clobber output publication."""

import json
import math
import os
from pathlib import Path
import re
import stat
from uuid import uuid4

from cerbi.validation.models import content_binding

MAX_INPUT_BYTES = 8 * 1024 * 1024
MAX_OUTPUT_BYTES = 64 * 1024 * 1024
MAX_PACKAGE_BYTES = 128 * 1024 * 1024


class OperatorError(Exception):
    """An anticipated operational failure with a stable CLI category and exit code."""

    def __init__(self, category: str, message: str, code: int = 3):
        super().__init__(message)
        self.category, self.code = category, code


def exact(value: object, keys: set[str], field: str) -> dict:
    if type(value) is not dict or set(value) != keys:
        actual = set(value) if type(value) is dict else set()
        raise ValueError(f"{field}: missing {sorted(keys - actual)}; unknown {sorted(actual - keys)}")
    return value


def version(value: object) -> None:
    if type(value) is not int or value != 1:
        raise ValueError("schema_version: expected integer 1")


def _pairs(pairs: list) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _nonfinite(value: str) -> None:
    raise ValueError(f"nonfinite JSON number: {value}")


def read_json(path: str | Path, *, max_bytes: int = MAX_INPUT_BYTES) -> object:
    """Decode UTF-8 JSON, bounding bytes before parsing and shape before use."""
    path = Path(path)
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_OUTPUT_BYTES:
        raise ValueError("max_bytes must be an integer between 1 and 64 MiB")
    try:
        safe_path(path)
        with path.open("rb") as handle:
            data = handle.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise OperatorError("ResourceLimit", f"{path.name}: exceeds {max_bytes} bytes", 11)
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_nonfinite)
        pending, nodes = [(value, 0)], 0
        while pending:
            item, depth = pending.pop()
            nodes += 1
            if depth > 24 or nodes > 250_000:
                raise OperatorError("ResourceLimit", f"{path.name}: exceeds JSON depth/node limit", 11)
            if type(item) in (dict, list):
                if len(item) > 20_000:
                    raise OperatorError("ResourceLimit", f"{path.name}: exceeds JSON collection limit", 11)
                pending.extend((x, depth + 1) for x in (item.values() if isinstance(item, dict) else item))
            elif type(item) is str and len(item) > 16_384:
                raise OperatorError("ResourceLimit", f"{path.name}: exceeds JSON string limit", 11)
            elif type(item) is float and not math.isfinite(item):
                raise ValueError("nonfinite JSON number")
        return value
    except (OSError, UnicodeError, ValueError, RecursionError) as error:
        raise OperatorError("InvalidDocument", f"{path.name}: {error}") from None


def safe_path(path: str | Path) -> Path:
    """Reject traversal, special files and filesystem redirections, including ancestors."""
    path = Path(path)
    if ".." in path.parts or str(path).startswith(("\\\\?\\", "\\\\.\\")):
        raise OperatorError("UnsafePath", "Parent traversal and device paths are forbidden", 4)
    for part in path.parts:
        if part == path.anchor:
            continue
        if any(c in part for c in (":", "\x00")) or part.endswith((".", " ")) or re.fullmatch(
            r"(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?", part
        ):
            raise OperatorError("UnsafePath", "Unsafe path component", 4)
    path = path.absolute()
    for component in (*reversed(path.parents), path):
        try:
            info = component.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 1024):
            raise OperatorError("UnsafePath", "Filesystem redirections are forbidden", 4)
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise OperatorError("UnsafePath", "Only ordinary files and directories are supported", 4)
    return path


def json_bytes(value: object) -> bytes:
    data = (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
    if len(data) > MAX_OUTPUT_BYTES:
        raise OperatorError("ResourceLimit", "Generated document exceeds 64 MiB", 11)
    return data


def publish(directory: Path, files: dict[str, bytes]) -> None:
    """Publish a new complete directory; failures retain a marked staging directory."""
    directory = safe_path(directory)
    if directory.exists():
        raise OperatorError("OutputExists", f"{directory.name}: choose a new destination; nothing overwritten", 10)
    if sum(len(data) for data in files.values()) > MAX_PACKAGE_BYTES:
        raise OperatorError("ResourceLimit", "Generated package exceeds 128 MiB", 11)
    if any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name) or name == "complete.json" for name in files):
        raise OperatorError("UnsafePath", "Generated filenames must be simple safe names", 10)
    for filename in files:
        safe_path(directory / filename)
    stage = directory.with_name(f".{directory.name}.incomplete-{uuid4().hex}")
    try:
        directory.parent.mkdir(parents=True, exist_ok=True)
        stage.mkdir()
        for name, data in files.items():
            with (stage / name).open("xb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
        (stage / "complete.json").write_bytes(json_bytes({"schema_version": 1, "files": sorted(files)}))
        stage.rename(directory)
    except OSError as error:
        raise OperatorError("OutputFailure", f"Output failed ({type(error).__name__}); inspect {stage.name}; choose a new destination", 10) from None


def sealed(value: dict) -> dict:
    return {"schema_version": 1, "payload": value, "binding": content_binding(value)}


def unseal(path: Path) -> dict:
    value = read_json(path)
    try:
        exact(value, {"schema_version", "payload", "binding"}, path.name)
        version(value["schema_version"])
        if type(value["payload"]) is not dict or content_binding(value["payload"]) != value["binding"]:
            raise ValueError("snapshot binding mismatch; restore original or create a new run")
        return value["payload"]
    except (TypeError, ValueError) as error:
        raise OperatorError("StaleSnapshot", f"{path.name}: {error}", 9) from None
