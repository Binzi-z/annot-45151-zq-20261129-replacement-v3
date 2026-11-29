"""Small-case exhaustive enumeration of two-machine interruption + recovery.

Model
-----
A scenario is (1) a tuple of *events* and (2) precedence constraints forming a
DAG.  Each event may **write** one immutable record and/or **claim** a state
that an observer or signer asserts.  We enumerate **every** linear extension
(every total order consistent with the DAG), replay each order through a tiny
simulator with two views, and audit every claim:

* the **signer view** sees all records written so far (published or not);
* the **observer view** sees only *published* records written so far.

A claim carries its own observation mode (``published`` or ``all``) and the
state / seal it asserts for a slot.  A claim is a violation when it disagrees
with the view it claims to observe, or when it treats two linked commitments as
independent.

Proving the auditor, not sampling it
------------------------------------
Every scenario also carries a **ground-truth** predicate: given a concrete
ordering, which claim events *should* be violations?  Exhaustive enumeration
then proves the auditor is **sound and complete** on this case -- for all N!
orderings, the set of claims the auditor flags equals the ground-truth set --
while the samples show both safe and unsafe interleavings actually occur.

Enumeration is bounded: an N-event scenario has at most N! orderings and we
refuse to enumerate beyond :data:`MAX_PERMUTATIONS`.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Iterable, Optional, Sequence

from .audit import link_reasons, linked
from .model import Slot

MAX_PERMUTATIONS = 40_320  # 8! -- refuse beyond this


class EnumerationLimit(RuntimeError):
    pass


@dataclass(frozen=True)
class Write:
    slot: str
    kind: str  # "reserve" | "seal" | "cancel"
    seal: Optional[str]
    published: bool = True
    received: bool = True


@dataclass(frozen=True)
class Claim:
    slot: str
    state: Optional[str] = None  # "consumed" | "cancelled" | "available" | None
    seal: Optional[str] = None
    observes: str = "published"  # "published" | "all"
    treats_independent_with: Optional[str] = None


@dataclass(frozen=True)
class Event:
    id: str
    station: str
    after: tuple[str, ...] = ()
    write: Optional[Write] = None
    claim: Optional[Claim] = None


GroundTruth = Callable[[tuple[str, ...], dict[str, int]], frozenset]


@dataclass(frozen=True)
class Scenario:
    name: str
    description: str
    events: tuple[Event, ...]
    ground_truth: GroundTruth
    notes: tuple[str, ...] = ()

    def index(self) -> dict[str, Event]:
        return {event.id: event for event in self.events}

    def predecessors(self) -> dict[str, set[str]]:
        known = {event.id for event in self.events}
        preds: dict[str, set[str]] = {event.id: set() for event in self.events}
        for event in self.events:
            for dep in event.after:
                if dep not in known:
                    raise ValueError(
                        f"scenario {self.name!r}: event {event.id!r} depends on "
                        f"unknown event {dep!r}"
                    )
                preds[event.id].add(dep)
        return preds


def parse_slot(slot_key: str) -> Slot:
    session, group, generation, source = slot_key.split("|")
    return Slot(
        session=session,
        group=int(group[1:]),
        generation=int(generation[1:]),
        source=source,
    )


def _count_permutations(n: int) -> int:
    total = 1
    for value in range(2, n + 1):
        total *= value
    return total


def linear_extensions(scenario: Scenario) -> Iterable[tuple[str, ...]]:
    events = scenario.events
    if _count_permutations(len(events)) > MAX_PERMUTATIONS:
        raise EnumerationLimit(
            f"scenario {scenario.name!r} has {len(events)} events "
            f"({_count_permutations(len(events))} orderings > {MAX_PERMUTATIONS})"
        )
    preds = scenario.predecessors()
    order: list[str] = []
    used: set[str] = set()

    def visit() -> Iterable[tuple[str, ...]]:
        if len(order) == len(events):
            yield tuple(order)
            return
        for event in events:
            if event.id in used:
                continue
            if not preds[event.id] <= used:
                continue
            used.add(event.id)
            order.append(event.id)
            yield from visit()
            order.pop()
            used.remove(event.id)

    yield from visit()


def _view_state(writes: Sequence[Write], slot: str, observes: str) -> Optional[str]:
    relevant = [
        write
        for write in writes
        if write.slot == slot and (observes == "all" or write.published)
    ]
    if not relevant:
        return None
    consumed = any(write.kind == "seal" for write in relevant)
    cancelled = any(write.kind == "cancel" and write.received for write in relevant)
    reserved = any(write.kind == "reserve" for write in relevant)
    if consumed and cancelled:
        return "conflict"
    if consumed:
        return "consumed"
    if cancelled:
        return "cancelled"
    if reserved:
        return "available"
    return None


def _view_seal(writes: Sequence[Write], slot: str, observes: str) -> Optional[str]:
    for write in writes:
        if (
            write.slot == slot
            and write.kind == "seal"
            and (observes == "all" or write.published)
        ):
            return write.seal
    return None


@dataclass(frozen=True)
class ClaimCheck:
    event_id: str
    slot: str
    ok: bool
    reason: str = ""


def replay_order(scenario: Scenario, order: Sequence[str]) -> tuple[ClaimCheck, ...]:
    """Replay one ordering, collecting a check for every claim."""

    index = scenario.index()
    writes: list[Write] = []
    checks: list[ClaimCheck] = []
    for event_id in order:
        event = index[event_id]
        if event.write is not None:
            writes.append(event.write)
        if event.claim is not None:
            claim = event.claim
            actual = _view_state(writes, claim.slot, claim.observes)
            actual_seal = _view_seal(writes, claim.slot, claim.observes)
            ok = True
            reasons: list[str] = []
            if claim.state is not None and actual != claim.state:
                ok = False
                reasons.append(
                    f"claimed {claim.state!r} but {claim.observes} view shows "
                    f"{actual!r}"
                )
            if claim.seal is not None and actual_seal != claim.seal:
                ok = False
                reasons.append(
                    f"claimed seal {claim.seal!r} but {claim.observes} view shows "
                    f"{actual_seal!r}"
                )
            if claim.treats_independent_with is not None:
                first = parse_slot(claim.slot)
                second = parse_slot(claim.treats_independent_with)
                if linked(first, second):
                    ok = False
                    reasons.append(
                        "claimed independent but linked by "
                        + ", ".join(link_reasons(first, second))
                    )
            checks.append(
                ClaimCheck(
                    event_id=event_id,
                    slot=claim.slot,
                    ok=ok,
                    reason="; ".join(reasons),
                )
            )
    return tuple(checks)


@dataclass(frozen=True)
class OrderingVerdict:
    order: tuple[str, ...]
    checks: tuple[ClaimCheck, ...]
    expected_violations: frozenset

    @property
    def detected_violations(self) -> frozenset:
        return frozenset(check.event_id for check in self.checks if not check.ok)

    @property
    def sound(self) -> bool:
        return self.detected_violations == self.expected_violations

    @property
    def clean(self) -> bool:
        return not self.detected_violations


@dataclass(frozen=True)
class EnumerationReport:
    scenario: str
    description: str
    orderings: int
    sound_orderings: int
    unsound_orderings: int
    clean_orderings: int
    unsafe_orderings: int
    misclassifications: tuple[dict[str, Any], ...]
    sample_bad: tuple[tuple[str, ...], ...]
    sample_good: tuple[tuple[str, ...], ...]
    notes: tuple[str, ...]

    @property
    def all_sound(self) -> bool:
        return self.unsound_orderings == 0

    @property
    def covers_both(self) -> bool:
        return self.clean_orderings > 0 and self.unsafe_orderings > 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "scenario": self.scenario,
            "description": self.description,
            "orderings": self.orderings,
            "sound_orderings": self.sound_orderings,
            "unsound_orderings": self.unsound_orderings,
            "clean_orderings": self.clean_orderings,
            "unsafe_orderings": self.unsafe_orderings,
            "misclassifications": list(self.misclassifications),
            "sample_bad": [list(order) for order in self.sample_bad],
            "sample_good": [list(order) for order in self.sample_good],
            "notes": list(self.notes),
            "all_sound": self.all_sound,
            "covers_both": self.covers_both,
        }


def _positions(order: Sequence[str]) -> dict[str, int]:
    return {event_id: index for index, event_id in enumerate(order)}


def enumerate_scenario(
    scenario: Scenario, *, sample: int = 3, check_ground_truth: bool = True
) -> EnumerationReport:
    """Enumerate every ordering; compare the auditor against ground truth."""

    verdicts: list[OrderingVerdict] = []
    for order in linear_extensions(scenario):
        expected = (
            scenario.ground_truth(order, _positions(order))
            if check_ground_truth
            else frozenset()
        )
        checks = replay_order(scenario, order)
        verdicts.append(
            OrderingVerdict(order=order, checks=checks, expected_violations=expected)
        )

    sound = 0
    clean = 0
    misclassifications: list[dict[str, Any]] = []
    bad_samples: list[tuple[str, ...]] = []
    good_samples: list[tuple[str, ...]] = []
    for verdict in verdicts:
        if verdict.sound:
            sound += 1
        else:
            misclassifications.append(
                {
                    "order": list(verdict.order),
                    "expected": sorted(verdict.expected_violations),
                    "detected": sorted(verdict.detected_violations),
                }
            )
        if verdict.clean:
            clean += 1
            if len(good_samples) < sample:
                good_samples.append(verdict.order)
        else:
            if len(bad_samples) < sample:
                bad_samples.append(verdict.order)

    unsafe = len(verdicts) - clean
    return EnumerationReport(
        scenario=scenario.name,
        description=scenario.description,
        orderings=len(verdicts),
        sound_orderings=sound,
        unsound_orderings=len(verdicts) - sound,
        clean_orderings=clean,
        unsafe_orderings=unsafe,
        misclassifications=tuple(misclassifications),
        sample_bad=tuple(bad_samples),
        sample_good=tuple(good_samples),
        notes=scenario.notes,
    )
