"""Conservative native-identity selection and rule-specific eligibility."""

from dataclasses import dataclass
from ipaddress import ip_address

from cerbi.models import EvidenceOrigin
from cerbi.normalization import AuthenticationEvent, DuplicateKind, DuplicateRelation, EventType, Outcome

from .models import AuthenticationGroup, IdentityGroup, RecordExclusion


@dataclass(frozen=True, slots=True)
class Selection:
    logical: tuple[AuthenticationEvent, ...]
    identities: tuple[IdentityGroup, ...]
    exclusions: tuple[RecordExclusion, ...]
    duplicates_by_representative: dict[str, tuple[AuthenticationEvent, ...]]
    duplicate_ids: frozenset[str]
    conflict_ids: frozenset[str]


def native_scope(event: AuthenticationEvent) -> tuple[str, str, str] | None:
    if event.native_event_id is None or event.meta.asset_id is None:
        return None
    return event.meta.source_id, event.meta.asset_id, event.native_event_id


def duplicate_content(event: AuthenticationEvent) -> tuple:
    """Check canonical compatibility, without replacing DEV-05 raw-content checks."""
    return (event.meta.origin, event.meta.asset_id, event.meta.service, event.meta.timestamp,
            event.outcome, event.event_type, event.username, event.source_address,
            event.message, event.process_id, event.native_event_id)


def select_events(events: tuple[AuthenticationEvent, ...], relations: tuple[DuplicateRelation, ...]) -> Selection:
    """Union relationships transitively; reject invalid context instead of guessing."""
    by_id = {event.meta.record_id: event for event in events}
    parent = {rid: rid for rid in by_id}
    rank = dict.fromkeys(by_id, 0)

    def root(rid: str) -> str:
        while parent[rid] != rid:
            parent[rid] = parent[parent[rid]]
            rid = parent[rid]
        return rid

    for relation in relations:
        if not isinstance(relation.kind, DuplicateKind):
            raise TypeError("relationship kind must be DuplicateKind")
        left, right = relation.record_id, relation.related_record_id
        if not isinstance(left, str) or not isinstance(right, str) or left == right or left not in by_id or right not in by_id:
            raise ValueError("duplicate relationship references must identify distinct available authentication records")
        first, second = by_id[left], by_id[right]
        scope = native_scope(first)
        if scope is None or scope != native_scope(second) or first.meta.origin is not second.meta.origin:
            raise ValueError("duplicate relationship lacks a compatible native identity and origin")
        if relation.kind is DuplicateKind.DUPLICATE and duplicate_content(first) != duplicate_content(second):
            raise ValueError("identical-duplicate relationship contradicts canonical content")
        a, b = root(left), root(right)
        if a != b:
            if rank[a] < rank[b]:
                a, b = b, a
            parent[b] = a
            if rank[a] == rank[b]:
                rank[a] += 1

    conflicts = {root(r.record_id) for r in relations if r.kind is DuplicateKind.CONFLICT}
    scopes = {}
    components = {}
    for rid, event in by_id.items():
        component = root(rid)
        components.setdefault(component, []).append(rid)
        scope = native_scope(event)
        if scope is not None:
            previous = scopes.setdefault(scope, component)
            if previous != component:
                raise ValueError("repeated native identity lacks a complete relationship group; normalize together")

    logical, identities, exclusions, duplicates = [], [], [], {}
    duplicate_ids, conflict_ids = set(), set()
    for component in sorted(components, key=lambda key: min(components[key])):
        ids = tuple(sorted(components[component]))
        if component in conflicts:
            conflict_ids.update(ids)
            identities.append(IdentityGroup(None, ids, True))
            exclusions.append(RecordExclusion(ids, ("conflicting_native_identity",)))
            continue
        representative = ids[0]
        logical.append(by_id[representative])
        if len(ids) > 1:
            identities.append(IdentityGroup(representative, ids, False))
            duplicate_ids.update(ids[1:])
            duplicates[representative] = tuple(by_id[rid] for rid in ids[1:])
            exclusions.append(RecordExclusion(ids[1:], ("reliable_duplicate",)))
    return Selection(tuple(logical), tuple(identities), tuple(exclusions), duplicates,
                     frozenset(duplicate_ids), frozenset(conflict_ids))


def rule_eligibility(event: AuthenticationEvent) -> tuple[AuthenticationGroup | None, tuple[str, ...]]:
    """SSH requires a remote address; sudo/login permit an absent remote address."""
    reasons = []
    if event.meta.origin is EvidenceOrigin.EXTERNAL:
        return None, ("external_authentication_excluded",)
    if event.event_type is not EventType.AUTHENTICATION:
        return None, ("not_authentication_attempt",)
    if event.outcome is Outcome.UNKNOWN:
        reasons.append("unknown_outcome")
    for name, value in (("timestamp", event.meta.timestamp), ("asset", event.meta.asset_id),
                        ("service", event.meta.service), ("username", event.username)):
        if value is None:
            reasons.append(f"missing_{name}")
    if event.meta.service is not None and event.meta.service not in ("ssh", "sudo", "login"):
        reasons.append("unsupported_service")
    if event.meta.service == "ssh" and event.source_address is None:
        reasons.append("missing_source_address")
    if event.source_address is not None:
        try:
            ip_address(event.source_address)
        except ValueError:
            reasons.append("invalid_source_address")
    if reasons:
        return None, tuple(reasons)
    return AuthenticationGroup(event.meta.source_id, event.meta.origin, event.meta.asset_id,
                               event.meta.service, event.username, event.source_address), ()
