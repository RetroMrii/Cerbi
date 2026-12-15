"""Chronological failure episodes and strictly subsequent authentication success."""

from collections import deque

from cerbi.normalization import AuthenticationEvent, Outcome

from .models import AuthenticationGroup, AuthenticationRuleConfig, SecurityObservation


def event_key(event: AuthenticationEvent) -> tuple:
    return event.meta.timestamp, event.meta.record_id


def failure_episodes(events: list[AuthenticationEvent], config: AuthenticationRuleConfig) -> list[tuple[AuthenticationEvent, ...]]:
    """Find disjoint qualifying windows; freeze their start at first qualification."""
    pending = deque()
    active = None
    episodes = []
    for event in events:
        if event.outcome is not Outcome.FAILURE:
            continue
        if active is not None:
            if event.meta.timestamp - active[0].meta.timestamp <= config.failure_window:
                active.append(event)
                continue
            episodes.append(tuple(active))
            active = None
        pending.append(event)
        while event.meta.timestamp - pending[0].meta.timestamp > config.failure_window:
            pending.popleft()
        if len(pending) >= config.failure_threshold:
            active = list(pending)
            pending.clear()
    if active is not None:
        episodes.append(tuple(active))
    return episodes


def detect(
    groups: dict[AuthenticationGroup, list[AuthenticationEvent]],
    duplicates: dict[str, tuple[AuthenticationEvent, ...]],
    config: AuthenticationRuleConfig,
    limitations: tuple[str, ...],
) -> tuple[SecurityObservation, ...]:
    """Allocate IDs in group/episode order; a success supports at most one episode."""
    observations = []
    for group in sorted(groups, key=AuthenticationGroup.sort_key):
        events = sorted(groups[group], key=event_key)
        successes = [event for event in events if event.outcome is Outcome.SUCCESS]
        success_index = 0
        for episode in failure_episodes(events, config):
            failure_refs = tuple(event.meta for event in episode)
            failure_ids = tuple(ref.record_id for ref in failure_refs)
            duplicate_refs = tuple(sorted(
                (duplicate.meta for event in episode for duplicate in duplicates.get(event.meta.record_id, ())),
                key=lambda meta: meta.record_id,
            ))
            observation_id = f"OBS-{len(observations) + 1:03d}"
            observations.append(SecurityObservation(
                observation_id, "AUTH-001", group, failure_refs[0].timestamp, failure_refs[-1].timestamp,
                failure_refs, duplicate_refs, failure_ids, config, limitations,
            ))
            while success_index < len(successes) and successes[success_index].meta.timestamp <= failure_refs[-1].timestamp:
                success_index += 1
            if success_index == len(successes):
                continue
            success = successes[success_index]
            elapsed = success.meta.timestamp - failure_refs[-1].timestamp
            if elapsed > config.follow_up_window:
                continue
            success_index += 1
            all_duplicates = tuple(sorted(
                duplicate_refs + tuple(event.meta for event in duplicates.get(success.meta.record_id, ())),
                key=lambda meta: meta.record_id,
            ))
            observations.append(SecurityObservation(
                f"OBS-{len(observations) + 1:03d}", "AUTH-002", group,
                failure_refs[0].timestamp, success.meta.timestamp, failure_refs + (success.meta,),
                all_duplicates, failure_ids, config, limitations, success.meta.record_id,
                elapsed, (observation_id,),
            ))
    return tuple(observations)
