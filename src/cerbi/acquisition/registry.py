"""Explicit source approval; registration establishes no evidence authenticity."""

import ipaddress
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from cerbi.models import AcquisitionMethod, EvidenceSource

from .types import AcquisitionError, validate_source_id


def _validate_url(url: str) -> None:
    """Validate destination syntax without DNS lookup or network contact."""
    invalid = AcquisitionError("InvalidURL", "An explicit valid HTTP/HTTPS URL is required.")
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url) or "\\" in url:
        raise invalid
    try:
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.netloc or not parts.hostname:
            raise invalid
        if parts.username is not None or parts.password is not None or parts.fragment:
            raise invalid
        if parts.netloc.endswith(":") or parts.port == 0:
            raise invalid
        host = parts.hostname
        if "[" in parts.netloc or "]" in parts.netloc:
            if re.fullmatch(r"\[[0-9a-fA-F:.]+\](?::[0-9]+)?", parts.netloc) is None:
                raise invalid
        if "%" in host or re.search(r"%(?![0-9a-fA-F]{2})", url):
            raise invalid
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if ":" in host or re.fullmatch(r"[0-9.]+", host):
                raise invalid
            ascii_host = host.encode("idna").decode("ascii").rstrip(".")
            if len(ascii_host) > 253 or any(
                re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label) is None
                for label in ascii_host.split(".")
            ):
                raise invalid
    except (ValueError, UnicodeError):
        raise invalid from None


@dataclass(frozen=True, slots=True)
class _Approval:
    source: EvidenceSource
    location: str
    directory: bool

    @property
    def failure_location(self) -> str:
        if self.source.acquisition_method is AcquisitionMethod.HTTP:
            parts = urlsplit(self.location)
            return urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        return self.location


class SourceRegistry:
    """Trusted, in-memory approvals in registration order; directory scope is explicit."""

    def __init__(self, sources: Iterable[EvidenceSource] = ()) -> None:
        self._approved: dict[str, _Approval] = {}
        for source in sources:
            self.register(source)

    def register(self, source: EvidenceSource, *, directory: bool = False) -> None:
        """Approve one file/URL, or explicitly opt into immediate directory children."""
        if not isinstance(source, EvidenceSource):
            raise TypeError("source must be an EvidenceSource")
        if not isinstance(directory, bool):
            raise TypeError("directory must be bool")
        validate_source_id(source.source_id)
        if source.source_id in self._approved:
            raise AcquisitionError("DuplicateSource", "The source identifier is already registered.")
        if source.acquisition_method is AcquisitionMethod.HTTP:
            if directory:
                raise AcquisitionError("InvalidTargetType", "HTTP directory acquisition is unsupported.")
            _validate_url(source.location)
            location = source.location
        elif source.acquisition_method is AcquisitionMethod.LOCAL:
            path = Path(source.location)
            if "\x00" in source.location or ".." in path.parts:
                raise AcquisitionError("PathAuthorizationFailure", "Parent traversal is not allowed.")
            if source.location.startswith(("\\\\?\\", "\\\\.\\")):
                raise AcquisitionError("PathAuthorizationFailure", "Device paths are not allowed.")
            if any(":" in part for part in path.parts if part != path.anchor):
                raise AcquisitionError("PathAuthorizationFailure", "Alternate streams are not allowed.")
            # Pin relative approvals to this working directory without following links.
            location = str(path.absolute())
        else:
            raise AcquisitionError("UnsupportedMethod", "The acquisition method is unsupported.")
        self._approved[source.source_id] = _Approval(source, location, directory)

    def get(self, source_id: str) -> EvidenceSource:
        return self._approval(source_id).source

    @property
    def source_ids(self) -> tuple[str, ...]:
        return tuple(self._approved)

    def _approval(self, source_id: str) -> _Approval:
        validate_source_id(source_id)
        try:
            return self._approved[source_id]
        except KeyError:
            raise AcquisitionError("UnregisteredSource", "The source is not registered.") from None
