"""Single-writer filesystem layout, permanent reservations, and no-clobber publication."""

import errno
import os
import re
import stat
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import BinaryIO, Iterator

from .types import PreservationError, artifact_parts

DIRECTORIES = ("raw", "manifests", "reservations", "staging")


def _inspect(path: Path, *, missing_ok: bool = False) -> None:
    for component in (*reversed(path.parents), path):
        try:
            info = component.lstat()
        except FileNotFoundError:
            if missing_ok:
                continue
            raise
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise PreservationError("UnauthorizedDestination", "Filesystem redirections are forbidden.", fatal=True)


def io_error(error: OSError, *, artifact_id: str | None = None) -> PreservationError:
    if isinstance(error, FileExistsError):
        return PreservationError("ArtifactCollision", "A preservation destination already exists.", artifact_id=artifact_id, fatal=True)
    if isinstance(error, PermissionError):
        return PreservationError("StoragePermissionFailure", "Storage access was denied.", artifact_id=artifact_id)
    return PreservationError(
        "StorageIOFailure", "A storage operation failed.", artifact_id=artifact_id,
        fatal=error.errno in (errno.ENOSPC, getattr(errno, "EDQUOT", errno.ENOSPC)),
    )


@dataclass(frozen=True, slots=True)
class OwnedFile:
    relative: str
    identity: os.stat_result


class Storage:
    """An explicitly selected root. Existing evidence is never repaired or removed."""

    def __init__(self, root: str | Path) -> None:
        if not isinstance(root, (str, Path)):
            raise TypeError("root must be a path or string")
        path = Path(root)
        if (isinstance(root, str) and not root.strip()) or ".." in path.parts:
            raise PreservationError("InvalidRoot", "An explicit root without parent traversal is required.", fatal=True)
        if str(path).startswith(("\\\\?\\", "\\\\.\\")) or any(
            ":" in part or "\x00" in part for part in path.parts if part != path.anchor
        ):
            raise PreservationError("InvalidRoot", "The preservation root has unsafe components.", fatal=True)
        try:
            path = path.absolute()
            _inspect(path, missing_ok=True)
            path.mkdir(parents=True, exist_ok=True)
            self.root = path.resolve(strict=True)
            for name in DIRECTORIES:
                target = self.path(name)
                target.mkdir(exist_ok=True)
            self.check_layout()
        except OSError:
            raise PreservationError("InvalidRoot", "The preservation root could not be initialized.", fatal=True) from None

    def path(self, relative: str) -> Path:
        parts = PurePosixPath(relative)
        if (
            not relative or parts.is_absolute() or parts.as_posix() != relative
            or any(p in (".", "..") or ":" in p or "\\" in p or "\x00" in p for p in parts.parts)
        ):
            raise PreservationError("UnauthorizedDestination", "Only safe root-relative paths are allowed.", fatal=True)
        target = self.root.joinpath(*parts.parts)
        _inspect(target, missing_ok=True)
        if not target.resolve(strict=False).is_relative_to(self.root):
            raise PreservationError("UnauthorizedDestination", "Storage path escapes the configured root.", fatal=True)
        return target

    def check_layout(self) -> None:
        try:
            _inspect(self.root)
            for path in (self.root, *(self.path(name) for name in DIRECTORIES)):
                if not stat.S_ISDIR(path.stat().st_mode):
                    raise PreservationError("InvalidRoot", "Storage locations must remain directories.", fatal=True)
        except OSError:
            raise PreservationError("InvalidRoot", "The preservation root is unavailable or incomplete.", fatal=True) from None

    def inventory(self) -> dict[str, set[str]]:
        """Inspect controlled namespaces, never following nested redirections."""
        self.check_layout()
        items: dict[str, set[str]] = {}

        def add(path: Path, pattern: str, kind: str, source_id: str | None = None) -> None:
            relative = path.relative_to(self.root).as_posix()
            checked = self.path(relative)
            match = re.fullmatch(pattern, path.name)
            if not stat.S_ISREG(checked.stat().st_mode) or match is None:
                raise PreservationError("InvalidStorageState", "Unexpected entry in a controlled storage directory.", fatal=True)
            try:
                found_source, _ = artifact_parts(match[1])
            except (TypeError, ValueError):
                raise PreservationError("InvalidStorageState", "Invalid stored artifact identifier.", fatal=True) from None
            if source_id is not None and found_source != source_id:
                raise PreservationError("InvalidStorageState", "Raw artifact is in the wrong source directory.", fatal=True)
            actual_kind = match[2] + "_stage" if kind == "stage" else kind
            items.setdefault(match[1], set()).add(actual_kind)

        identifier = r"(E[0-9]{2,}-A[0-9]{3,})"
        for directory in sorted(self.path("raw").iterdir()):
            checked = self.path(directory.relative_to(self.root).as_posix())
            if re.fullmatch(r"E[0-9]{2,}", directory.name) is None or not checked.is_dir():
                raise PreservationError("InvalidStorageState", "Invalid raw source directory.", fatal=True)
            for path in sorted(checked.iterdir()):
                add(path, identifier + r"\.bin", "raw", directory.name)
        for directory, suffix, kind in (
            ("manifests", r"\.json", "manifest"),
            ("reservations", r"\.reserved", "reservation"),
            ("staging", r"\.(raw|manifest)\.tmp", "stage"),
        ):
            for path in sorted(self.path(directory).iterdir()):
                add(path, identifier + suffix, kind)
        return items

    def reserve(self, source_id: str) -> str:
        try:
            items = self.inventory()
        except OSError as error:
            # Allocation requires a readable inventory of every controlled
            # namespace; retrying later records cannot safely bypass this.
            failure = io_error(error)
            failure.fatal = True
            raise failure from None
        sequence = max((artifact_parts(key)[1] for key in items if artifact_parts(key)[0] == source_id), default=0) + 1
        artifact_id = f"{source_id}-A{sequence:03d}"
        relative = f"reservations/{artifact_id}.reserved"
        # Retained even if this operation fails: a permanent ID high-water ledger.
        try:
            with self.open(relative, "xb") as handle:
                handle.flush()
                os.fsync(handle.fileno())
        except OSError as error:
            failure = io_error(error, artifact_id=artifact_id)
            failure.fatal = True
            raise failure from None
        return artifact_id

    @contextmanager
    def open(self, relative: str, mode: str) -> Iterator[BinaryIO]:
        path = self.path(relative)
        if mode not in ("rb", "xb"):
            raise ValueError("storage permits read or exclusive creation only")
        if mode == "rb" and not stat.S_ISREG(path.stat().st_mode):
            raise PreservationError("InvalidFileType", "Stored content must be a regular file.")

        def opener(name: str, flags: int) -> int:
            return os.open(name, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0), 0o600)

        with open(path, mode, opener=opener) as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise PreservationError("InvalidFileType", "Stored content must be a regular file.")
            yield handle

    def write_stage(self, relative: str, data: bytes, owned: list[OwnedFile]) -> None:
        with self.open(relative, "xb") as handle:
            owned.append(OwnedFile(relative, os.fstat(handle.fileno())))
            if handle.write(data) != len(data):
                raise OSError(errno.EIO, "short write")
            handle.flush()
            os.fsync(handle.fileno())

    def publish(self, staged: str, final: str) -> None:
        # Hard-link publication is no-clobber on both Windows and POSIX. The
        # stages are on the same filesystem; unsupported filesystems fail safely.
        source, destination = self.path(staged), self.path(final)
        try:
            os.link(source, destination, follow_symlinks=False)
        except OSError as error:
            if error.errno in (errno.ENOTSUP, errno.EOPNOTSUPP, errno.EXDEV):
                failure = io_error(error)
                failure.fatal = True
                raise failure from None
            raise

    def cleanup(self, owned: list[OwnedFile]) -> tuple[str, ...]:
        pending = []
        for item in owned:
            try:
                path = self.path(item.relative)
                info = path.lstat()
                if not os.path.samestat(info, item.identity):
                    pending.append(item.relative)
                    continue
                path.unlink()
            except FileNotFoundError:
                pass
            except (OSError, PreservationError):
                pending.append(item.relative)
        return tuple(pending)
