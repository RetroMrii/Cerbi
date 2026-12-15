"""Workspace layout and append-only operation bundles for a trusted single writer."""

from pathlib import Path
import re

from cerbi.preservation import PreservationService
from cerbi.validation.models import identifier
from .configuration import load_configuration
from .files import MAX_INPUT_BYTES, OperatorError, exact, json_bytes, publish, read_json, safe_path, sealed, unseal, version

ENGINE_CONTRACT = "cerbi-dev10-v1"


def name(value: str) -> str:
    try:
        identifier(value)
        if len(value) > 50:
            raise ValueError("maximum identifier length is 50")
        safe_path(Path(value))
    except ValueError as error:
        raise OperatorError("InvalidIdentifier", str(error), 2) from None
    return value


def check_marker(directory: Path, expected: str) -> None:
    try:
        marker = read_json(directory / "complete.json")
        exact(marker, {"schema_version", "files"}, "completion marker")
        version(marker["schema_version"])
        if marker["files"] != [expected] or not safe_path(directory / expected).is_file():
            raise ValueError("completion marker does not match the operation files")
    except (OperatorError, ValueError) as error:
        raise OperatorError("InvalidWorkspace", f"{directory.name}: incomplete or invalid operation: {error}", 4) from None


class Workspace:
    def __init__(self, root: str | Path):
        self.root = safe_path(root)
        try:
            meta = read_json(self.root / "workspace.json")
            exact(meta, {"schema_version", "investigation_id", "engine_contract"}, "workspace")
            version(meta["schema_version"])
            name(meta["investigation_id"])
            if meta["engine_contract"] != ENGINE_CONTRACT:
                raise ValueError("unsupported engine contract")
            for directory in ("evidence/raw", "evidence/manifests", "evidence/reservations", "evidence/staging", "state/acquisitions", "state/runs", "reports"):
                if not safe_path(self.root / directory).is_dir():
                    raise ValueError(f"incomplete workspace: missing {directory}")
            self.investigation_id = meta["investigation_id"]
            self.config = load_configuration(self.root / "configuration.json")
            if self.config.investigation_id != self.investigation_id:
                raise ValueError("configuration investigation_id changed")
        except (OperatorError, ValueError, OSError) as error:
            raise OperatorError("InvalidWorkspace", str(error), 4) from None

    @classmethod
    def create(cls, root: str | Path, config_path: str | Path):
        config = load_configuration(config_path)
        root = safe_path(root)
        if root.exists():
            raise OperatorError("WorkspaceExists", "Use a new workspace directory; existing files are never replaced", 4)
        root.mkdir(parents=True)
        # Metadata is written last. Interrupted initialization remains visibly incomplete.
        PreservationService(root / "evidence")
        for folder in ("state/acquisitions", "state/runs", "reports"):
            (root / folder).mkdir(parents=True)
        (root / "configuration.json").write_bytes(json_bytes(config.document()))
        (root / "workspace.json").write_bytes(json_bytes({"schema_version": 1,
            "investigation_id": config.investigation_id, "engine_contract": ENGINE_CONTRACT}))
        return cls(root)

    def store(self, *, writing: bool = False) -> PreservationService:
        return PreservationService(self.root / "evidence", self.config.registry() if writing else None)

    def run_path(self, run_id: str) -> Path:
        return safe_path(self.root / "state/runs" / name(run_id))

    def output(self, destination: str | Path) -> Path:
        target = safe_path(destination)
        if self.root.is_relative_to(target) or (target.is_relative_to(self.root) and not target.is_relative_to(self.root / "reports")):
            raise OperatorError("UnsafeOutput", "Choose a new report directory outside the workspace or under workspace/reports", 10)
        return target


def bundles(directory: Path) -> list[Path]:
    """Only complete sequential revisions are eligible; never ignore an incomplete revision."""
    safe_path(directory)
    if not directory.exists():
        return []
    result = []
    for item in directory.iterdir():
        safe_path(item)
        if item.name.startswith("."):
            raise OperatorError("IncompleteOperation", f"Inspect {directory.name}/{item.name} before continuing", 4)
        if not item.is_dir() or re.fullmatch(r"R[0-9]{4}", item.name) is None or not (item / "complete.json").is_file():
            raise OperatorError("InvalidWorkspace", f"Invalid revision in {directory.name}", 4)
        check_marker(item, "record.json")
        result.append(item)
        if len(result) > 1000:
            raise OperatorError("ResourceLimit", "At most 1000 revisions per stage", 11)
    result.sort()
    if [p.name for p in result] != [f"R{i:04d}" for i in range(1, len(result) + 1)]:
        raise OperatorError("InvalidWorkspace", "Revision sequence has missing entries", 4)
    return result


def append(directory: Path, payload: dict) -> str:
    existing = bundles(directory)
    if len(existing) >= 1000:
        raise OperatorError("ResourceLimit", "At most 1000 revisions per stage", 11)
    revision = f"R{len(existing) + 1:04d}"
    data = json_bytes(sealed(payload))
    if len(data) > MAX_INPUT_BYTES:
        raise OperatorError("ResourceLimit", "Stored revision exceeds the 8 MiB reload limit", 11)
    publish(directory / revision, {"record.json": data})
    return revision


def revision(directory: Path, selected: str | None = None) -> tuple[str | None, dict | None]:
    existing = bundles(directory)
    if selected is None:
        chosen = existing[-1] if existing else None
    else:
        if re.fullmatch(r"R[0-9]{4}", selected) is None:
            raise OperatorError("InvalidRevision", "Use an emitted revision ID such as R0001", 4)
        chosen = next((p for p in existing if p.name == selected), None)
        if chosen is None:
            raise OperatorError("MissingRevision", f"{selected}: revision not found", 4)
    return (chosen.name, unseal(chosen / "record.json")) if chosen else (None, None)
