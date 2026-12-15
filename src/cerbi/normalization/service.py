"""Integrity-gated normalization of bounded snapshots from preserved artifacts."""

import hashlib
import json
import os
import stat
from collections.abc import Sequence
from dataclasses import replace

from cerbi.preservation import IntegrityStatus, PreservationError, PreservationService, PreservedRecord

from .configuration import claim, configuration, expand_report, reference
from .formats import ParseError, read_rows, resolve_format
from .journal import journal
from .models import (
    AuthenticationEvent, DuplicateKind, DuplicateRelation, InputFormat,
    NormalizationBatch, NormalizationFailure, NormalizationIssue, NormalizationLimits,
    NormalizationResult, NormalizationSpec, SourceSchema,
)
from .parsing import Fields


class NormalizationService:
    """Read-only, sequential parsing; no arbitrary source paths or persistent output."""

    def __init__(self, preservation: PreservationService, *, limits: NormalizationLimits | None = None) -> None:
        if not isinstance(preservation, PreservationService):
            raise TypeError("preservation must be a PreservationService")
        if limits is not None and not isinstance(limits, NormalizationLimits):
            raise TypeError("limits must be NormalizationLimits")
        self.preservation = preservation
        self.limits = limits if limits is not None else NormalizationLimits()

    def _snapshot(self, record: PreservedRecord, maximum: int) -> bytes:
        root = self.preservation.root
        path = root / record.artifact.preserved_path
        for component in (*reversed(path.parents), path):
            info = component.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ParseError("UnauthorizedSnapshot", "Snapshot path contains a filesystem redirection.")
        if not path.resolve(strict=True).is_relative_to(root):
            raise ParseError("UnauthorizedSnapshot", "Snapshot path escapes the preservation root.")
        if not stat.S_ISREG(path.stat().st_mode):
            raise ParseError("InvalidSnapshotType", "Snapshot content must be a regular file.")

        def opener(name: str, flags: int) -> int:
            return os.open(name, flags | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))

        with open(path, "rb", opener=opener) as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise ParseError("InvalidSnapshotType", "Snapshot content must be a regular file.")
            content = handle.read(maximum + 1)
        if len(content) > maximum:
            raise ParseError("ResourceLimit", "Snapshot exceeds the configured input byte limit.")
        if len(content) != record.artifact.size_bytes:
            raise ParseError("SnapshotSizeMismatch", "Snapshot byte count differs from verified metadata.")
        if hashlib.sha256(content).hexdigest() != record.artifact.sha256:
            raise ParseError("SnapshotChecksumMismatch", "Snapshot digest differs from verified metadata.")
        return content

    def normalize(self, spec: NormalizationSpec) -> NormalizationResult:
        if not isinstance(spec, NormalizationSpec):
            raise TypeError("normalize requires a NormalizationSpec")
        return self._normalize(spec, self.limits, {})

    def _normalize(self, spec: NormalizationSpec, limits: NormalizationLimits, seen: dict) -> NormalizationResult:
        source_id = None
        input_bytes = 0
        records, issues, failures, fingerprints = [], [], [], {}
        try:
            try:
                preserved = self.preservation.load(spec.artifact_id)
            except PreservationError:
                verified = self.preservation.verify(spec.artifact_id)
                return NormalizationResult(spec.artifact_id, failures=(NormalizationFailure(
                    spec.artifact_id, None, "IntegrityFailure", "Preserved metadata could not be validated.",
                    verified.status, "integrity"),))
            source_id = preserved.source.source_id
            if preserved.artifact.size_bytes > limits.max_input_bytes:
                raise ParseError("ResourceLimit", "Recorded artifact size exceeds the configured input byte limit.")
            verified = self.preservation.verify(spec.artifact_id)
            if verified.status is not IntegrityStatus.VERIFIED:
                return NormalizationResult(spec.artifact_id, failures=(NormalizationFailure(
                    spec.artifact_id, source_id, "IntegrityFailure", "Artifact failed preservation integrity verification.",
                    verified.status, "integrity"),))
            if self.preservation.load(spec.artifact_id) != preserved:
                raise ParseError("MetadataChanged", "Manifest changed during integrity gating; retry after supervisor review.")
            fmt = resolve_format(spec, preserved.artifact.original_filename, preserved.source.source_type)
            input_bytes = preserved.artifact.size_bytes
            snapshot = self._snapshot(preserved, limits.max_input_bytes)
            try:
                content = snapshot.decode("utf-8-sig")
            except UnicodeError:
                raise ParseError("InvalidEncoding", "Evidence must be UTF-8, optionally with a UTF-8 BOM.") from None
            del snapshot
            rows = read_rows(content, fmt, spec.source_schema, limits)
            if spec.source_schema is SourceSchema.CONFIGURATION and fmt is InputFormat.JSON:
                try:
                    report_row = next(rows)
                finally:
                    rows.close()
                rows = expand_report(report_row, limits)
            try:
                for count, row in enumerate(rows, 1):
                    if count > limits.max_records:
                        raise ParseError("ResourceLimit", "Record processing limit reached; remaining input was not normalized.")
                    try:
                        if row.error is not None:
                            raise row.error
                        fields = Fields(preserved, row, issues)
                        if spec.source_schema is SourceSchema.JOURNAL:
                            normalized = journal(fields)
                            fingerprints[normalized.meta.record_id] = hashlib.sha256(
                                json.dumps(row.value, sort_keys=True, separators=(",", ":")).encode("utf-8")
                            ).hexdigest()
                        elif spec.source_schema is SourceSchema.CONFIGURATION:
                            normalized = configuration(fields, fmt)
                        elif spec.source_schema is SourceSchema.LAB_REFERENCE:
                            normalized = reference(fields)
                        else:
                            normalized = claim(fields)
                        records.append(normalized)
                    except ParseError as error:
                        issues.append(NormalizationIssue(spec.artifact_id, source_id, row.locator,
                                                         error.category, str(error), error.field))
            finally:
                rows.close()
        except ParseError as error:
            status = {
                "UnauthorizedSnapshot": IntegrityStatus.PATH_AUTHORIZATION_FAILURE,
                "InvalidSnapshotType": IntegrityStatus.INVALID_FILE_TYPE,
                "SnapshotSizeMismatch": IntegrityStatus.SIZE_MISMATCH,
                "SnapshotChecksumMismatch": IntegrityStatus.CHECKSUM_MISMATCH,
                "MetadataChanged": IntegrityStatus.INVALID_MANIFEST,
            }.get(error.category)
            failures.append(NormalizationFailure(spec.artifact_id, source_id, error.category, str(error),
                                                 status, "integrity" if status else "normalization"))
            if error.category == "InvalidCSVStructure":
                records.clear()
        except (OSError, PreservationError):
            failures.append(NormalizationFailure(spec.artifact_id, source_id, "SnapshotReadFailure",
                                                 "Verified content could not be read safely.",
                                                 IntegrityStatus.UNREADABLE_ARTIFACT, "integrity"))
        relations = []
        for record in records:
            if not isinstance(record, AuthenticationEvent) or not record.native_event_id or not record.meta.asset_id:
                continue
            scope = (record.meta.source_id, record.meta.asset_id, record.native_event_id)
            fingerprint = fingerprints[record.meta.record_id]
            previous = seen.get(scope)
            if previous is not None:
                previous_id, previous_fingerprint = previous
                kind = DuplicateKind.DUPLICATE if fingerprint == previous_fingerprint else DuplicateKind.CONFLICT
                relations.append(DuplicateRelation(record.meta.record_id, previous_id, kind))
                if kind is DuplicateKind.CONFLICT:
                    issues.append(NormalizationIssue(spec.artifact_id, source_id, record.meta.source_locator,
                                                     "ConflictingNativeIdentity", "Native identity repeats with conflicting source content; both records are retained.", "__CURSOR"))
            else:
                seen[scope] = (record.meta.record_id, fingerprint)
        return NormalizationResult(spec.artifact_id, tuple(records), tuple(issues), tuple(failures), tuple(relations), input_bytes)

    def normalize_many(self, specs: Sequence[NormalizationSpec]) -> NormalizationBatch:
        if isinstance(specs, (str, bytes)) or not isinstance(specs, Sequence):
            raise TypeError("specs must be an ordered sequence")
        if len(specs) > self.limits.max_batch_artifacts:
            raise ValueError("batch exceeds max_batch_artifacts; submit a smaller batch")
        if any(not isinstance(spec, NormalizationSpec) for spec in specs):
            raise TypeError("each batch item must be a NormalizationSpec")
        if len({spec.artifact_id for spec in specs}) != len(specs):
            raise ValueError("an artifact may appear only once in a normalization batch")
        results, seen = [], {}
        byte_budget, record_budget = self.limits.max_batch_input_bytes, self.limits.max_batch_records
        for index, spec in enumerate(specs):
            if byte_budget <= 0 or record_budget <= 0:
                return NormalizationBatch(tuple(results), tuple(s.artifact_id for s in specs[index:]))
            limits = replace(self.limits, max_input_bytes=min(self.limits.max_input_bytes, byte_budget),
                             max_records=min(self.limits.max_records, record_budget))
            result = self._normalize(spec, limits, seen)
            results.append(result)
            byte_budget -= result.input_bytes
            record_budget -= len(result.records)
        return NormalizationBatch(tuple(results))
