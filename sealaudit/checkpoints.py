"""Recoverable-checkpoint reasoning (deliberately kept out of the audit).

A *recoverable* checkpoint is mutable state, so it can never be used by the
independent check in :mod:`sealaudit.audit`.  Here we only *explain* what a
checkpoint claimed, against the immutable record timeline.

Requirements handled
--------------------
* **Request binding.**  A checkpoint is admissible only when its
  ``request_binding`` resolves to a known request on exactly one commitment.
* **Actually-visible response.**  The ``visible`` response must equal the
  state an observer could see at ``after_seq`` -- computed from *published*
  records only, never the checkpoint's own claim.
* **Multiple checkpoints, jointly.**  Several checkpoints are explained
  together: each must be individually admissible *and* the sequence must be
  timeline-monotone, so no later checkpoint may contradict an earlier one
  except through records that actually fall between them.

The state an observer sees is derived solely from immutable published records
with ``seq <= position``.  Nothing here feeds back into the audit verdict.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional, Sequence

from .model import Checkpoint, Log, Record

STATES = ("available", "consumed", "cancelled")
CONFLICT = "conflict"


def observable_states(
    records: Sequence[Record], position: int, *, only_published: bool = True
) -> dict[str, str]:
    """Return ``slot_key -> state`` as visible at ``position``.

    Visibility means the record was published and its ``seq`` is at or before
    ``position``.  Precedence: a consumption dominates a cancellation, and a
    simultaneous consumption *and* received cancellation is reported as a
    conflict rather than silently resolved.
    """

    visible = [
        record
        for record in records
        if record.seq <= position and (record.published or not only_published)
    ]
    slots = {record.slot.key() for record in visible}
    states: dict[str, str] = {}
    for key in slots:
        on_slot = [record for record in visible if record.slot.key() == key]
        consumed = any(record.kind == "seal" for record in on_slot)
        cancelled = any(
            record.kind == "cancel" and record.received for record in on_slot
        )
        reserved = any(record.kind == "reserve" for record in on_slot)
        if consumed and cancelled:
            states[key] = CONFLICT
        elif consumed:
            states[key] = "consumed"
        elif cancelled:
            states[key] = "cancelled"
        elif reserved:
            states[key] = "available"
        else:
            states[key] = "available"
    return states


def request_registry(records: Sequence[Record]) -> dict[str, list[Record]]:
    """Map each request binding to the records that carry it."""

    registry: dict[str, list[Record]] = {}
    for record in records:
        if record.request:
            registry.setdefault(record.request, []).append(record)
    for bucket in registry.values():
        bucket.sort(key=lambda record: record.order_key())
    return registry


@dataclass(frozen=True)
class CheckpointExplanation:
    id: str
    admissible: bool
    request_bound: bool
    response_visible: bool
    slots: tuple[str, ...]
    claimed_state: Optional[str]
    actual_state: Optional[str]
    claimed_seal: Optional[str]
    actual_seal: Optional[str]
    reasons: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "admissible": self.admissible,
            "request_bound": self.request_bound,
            "response_visible": self.response_visible,
            "slots": list(self.slots),
            "claimed_state": self.claimed_state,
            "actual_state": self.actual_state,
            "claimed_seal": self.claimed_seal,
            "actual_seal": self.actual_seal,
            "reasons": list(self.reasons),
        }


def _actual_seal(
    records: Sequence[Record], slot_key: str, position: int
) -> Optional[str]:
    for record in sorted(records, key=lambda item: item.order_key()):
        if (
            record.kind == "seal"
            and record.published
            and record.slot.key() == slot_key
            and record.seq <= position
            and record.seal
        ):
            return record.seal
    return None


def explain_checkpoint(
    checkpoint: Checkpoint, records: Sequence[Record]
) -> CheckpointExplanation:
    """Explain one checkpoint against the immutable timeline."""

    reasons: list[str] = []
    registry = request_registry(records)

    bound = registry.get(checkpoint.request_binding, [])
    request_bound = bool(bound)
    slots: tuple[str, ...] = ()
    if not request_bound:
        reasons.append(
            f"request binding {checkpoint.request_binding!r} resolves to no record"
        )
    else:
        slot_keys = sorted({record.slot.key() for record in bound})
        slots = tuple(slot_keys)
        if len(slot_keys) != 1:
            reasons.append(
                f"request binding spans {len(slot_keys)} commitments: "
                f"{', '.join(slot_keys)}"
            )

    states = observable_states(records, checkpoint.after_seq)
    if len(slots) == 1:
        actual_state = states.get(slots[0])
        actual_seal = _actual_seal(records, slots[0], checkpoint.after_seq)
    else:
        actual_state = None
        actual_seal = None

    claimed_state = checkpoint.claimed_state
    claimed_seal = checkpoint.claimed_seal

    response_visible = True
    if claimed_state is not None:
        if actual_state is None:
            response_visible = False
            reasons.append("claimed state has no uniquely-bound commitment to compare")
        elif claimed_state != actual_state:
            response_visible = False
            reasons.append(
                f"claimed state {claimed_state!r} != visible state "
                f"{actual_state!r} at seq<={checkpoint.after_seq}"
            )
    if claimed_seal is not None:
        if actual_seal != claimed_seal:
            response_visible = False
            reasons.append(
                f"claimed seal {claimed_seal!r} != visible seal "
                f"{actual_seal!r} at seq<={checkpoint.after_seq}"
            )

    if not checkpoint.published:
        reasons.append("checkpoint itself is unpublished (not independently observable)")

    admissible = request_bound and response_visible and len(slots) == 1
    return CheckpointExplanation(
        id=checkpoint.id,
        admissible=admissible,
        request_bound=request_bound,
        response_visible=response_visible,
        slots=slots,
        claimed_state=claimed_state,
        actual_state=actual_state,
        claimed_seal=claimed_seal,
        actual_seal=actual_seal,
        reasons=tuple(reasons),
    )


@dataclass(frozen=True)
class RecoveryReport:
    explanations: tuple[CheckpointExplanation, ...]
    joint_consistent: bool
    joint_reasons: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "explanations": [item.as_dict() for item in self.explanations],
            "joint_consistent": self.joint_consistent,
            "joint_reasons": list(self.joint_reasons),
        }


def recover(log: Log) -> RecoveryReport:
    """Explain *all* checkpoints jointly against the immutable records."""

    checkpoints = sorted(log.checkpoints, key=lambda cp: (cp.after_seq, cp.id))
    explanations = tuple(
        explain_checkpoint(checkpoint, log.records) for checkpoint in checkpoints
    )

    joint_reasons: list[str] = []
    for explanation in explanations:
        if not explanation.admissible:
            joint_reasons.append(
                f"checkpoint {explanation.id} is inadmissible: "
                + "; ".join(explanation.reasons)
            )

    # Timeline monotonicity: each checkpoint must be at or after the previous
    # one, and an earlier admissible claim must not be contradicted by a later
    # one *without* an intervening record that explains the change.
    previous: Optional[Checkpoint] = None
    for checkpoint in checkpoints:
        if previous is not None and checkpoint.after_seq < previous.after_seq:
            joint_reasons.append(
                f"checkpoint {checkpoint.id} (seq<={checkpoint.after_seq}) precedes "
                f"{previous.id} (seq<={previous.after_seq}) but is listed later"
            )
        previous = checkpoint

    # Cross-check: if two admissible checkpoints claim the same slot and a
    # later one differs, there must be at least one published record strictly
    # between their positions that touches the slot.
    states_by_pos = [
        (cp, observable_states(log.records, cp.after_seq)) for cp in checkpoints
    ]
    for index, (earlier, earlier_states) in enumerate(states_by_pos):
        for later, later_states in states_by_pos[index + 1 :]:
            for slot, earlier_state in earlier_states.items():
                later_state = later_states.get(slot)
                if later_state is None or later_state == earlier_state:
                    continue
                intervening = [
                    record
                    for record in log.records
                    if earlier.after_seq < record.seq <= later.after_seq
                    and record.published
                    and record.slot.key() == slot
                ]
                if not intervening:
                    joint_reasons.append(
                        f"slot {slot} changed {earlier_state!r}->{later_state!r} "
                        f"between {earlier.id} and {later.id} with no published "
                        f"record in between"
                    )

    joint_consistent = not joint_reasons
    return RecoveryReport(
        explanations=explanations,
        joint_consistent=joint_consistent,
        joint_reasons=tuple(joint_reasons),
    )
