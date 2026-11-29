"""Immutable audit: independence, consumption and shortest ambiguity proofs.

This module is the *independent* checker.  It is given only the immutable
signer records and never touches :class:`~sealaudit.model.Checkpoint`, so its
verdicts cannot depend on a mutable checkpoint.  (The checkpoint replay lives
in :mod:`sealaudit.checkpoints` and is kept separate on purpose.)

Rules implemented
-----------------
* **Identity, not tags.**  A commitment is its :class:`Slot`
  ``(session, group, generation, source)``.  The public ``tag`` is never used
  to decide identity or independence.
* **Independence.**  Two commitments are *linked* (not independent) when they
  share any of the three named discriminators:
  the session scope, the participant control group, or the allocation source
  *within the same generation*.  Two commitments are independent iff none of
  those is shared.  Tags may thus coincide across generations without ever
  affecting the verdict.
* **Retry vs double consume.**  Seal records that repeat the *same* seal id on
  the *same* commitment are retries (allowed, counted).  A commitment consumed
  by two *distinct* seal ids is a double consumption; one seal id consuming
  two distinct commitments is seal reuse.  Both are violations.
* **Non-reusable set per generation.**  Every commitment carrying a definite
  seal consumption is non-reusable; we report the set per generation.
* **Shortest ambiguity proof.**  Among every witness that proves an ambiguity
  (double consumption, seal reuse, consumption/cancellation conflict, or a
  same-generation tag alias) we return the smallest set of records, breaking
  ties deterministically.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional, Sequence

from .model import Record, Slot

SEVERITY_ORDER = {"violation": 0, "ambiguity": 1, "notice": 2}


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    message: str
    record_ids: tuple[str, ...] = ()
    slot: Optional[Slot] = None

    def sort_key(self) -> tuple[int, str, tuple[str, ...]]:
        return (SEVERITY_ORDER.get(self.severity, 9), self.code, self.record_ids)

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
        }
        if self.record_ids:
            out["record_ids"] = list(self.record_ids)
        if self.slot is not None:
            out["slot"] = self.slot.key()
        return out


def slot_of(record: Record) -> Slot:
    return record.slot


def linked(a: Slot, b: Slot) -> bool:
    """Return True when two commitments are *not* independent.

    A shared session scope, a shared control group, or a shared allocation
    source inside the same generation each links the pair.  The tag plays no
    part.
    """

    if a.session == b.session:
        return True
    if a.group == b.group:
        return True
    if a.generation == b.generation and a.source == b.source:
        return True
    return False


def independent(a: Slot, b: Slot) -> bool:
    return not linked(a, b)


def link_reasons(a: Slot, b: Slot) -> tuple[str, ...]:
    reasons: list[str] = []
    if a.session == b.session:
        reasons.append("shared-session")
    if a.group == b.group:
        reasons.append("shared-control-group")
    if a.generation == b.generation and a.source == b.source:
        reasons.append("shared-allocation-source")
    return tuple(reasons)


def group_by_slot(records: Iterable[Record]) -> dict[str, list[Record]]:
    grouped: dict[str, list[Record]] = {}
    for record in records:
        grouped.setdefault(record.slot.key(), []).append(record)
    for bucket in grouped.values():
        bucket.sort(key=lambda item: item.order_key())
    return grouped


def seal_id_slots(records: Iterable[Record]) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for record in records:
        if record.kind == "seal" and record.seal:
            out.setdefault(record.seal, set()).add(record.slot.key())
    return out


@dataclass(frozen=True)
class Consumption:
    """Per-commitment consumption view used to derive the non-reusable set."""

    slot: Slot
    seal_ids: tuple[str, ...]
    record_ids: tuple[str, ...]
    retries: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "slot": self.slot.key(),
            "seal_ids": list(self.seal_ids),
            "record_ids": list(self.record_ids),
            "retries": self.retries,
        }


def consumptions(records: Sequence[Record]) -> dict[str, Consumption]:
    """Collapse seal records per commitment, separating retries from reuse."""

    result: dict[str, Consumption] = {}
    for key, bucket in group_by_slot(records).items():
        seals = [record for record in bucket if record.kind == "seal"]
        if not seals:
            continue
        seal_ids = sorted({record.seal for record in seals if record.seal})
        # Retries = extra seal records beyond the first attempt on this slot.
        retries = max(0, len(seals) - len(seal_ids))
        result[key] = Consumption(
            slot=seals[0].slot,
            seal_ids=tuple(seal_ids),
            record_ids=tuple(record.id for record in seals),
            retries=retries,
        )
    return result


@dataclass(frozen=True)
class AuditReport:
    generations: tuple[int, ...]
    non_reusable: Mapping[int, tuple[str, ...]]
    consumptions: Mapping[str, Consumption]
    findings: tuple[Finding, ...]
    shortest_ambiguity: Optional[Finding]
    independence_reasons: Mapping[tuple[str, str], tuple[str, ...]]

    @property
    def violations(self) -> tuple[Finding, ...]:
        return tuple(f for f in self.findings if f.severity == "violation")

    @property
    def ambiguities(self) -> tuple[Finding, ...]:
        return tuple(f for f in self.findings if f.severity == "ambiguity")

    @property
    def clean(self) -> bool:
        return not self.violations and not self.ambiguities

    def as_dict(self) -> dict[str, Any]:
        return {
            "generations": list(self.generations),
            "non_reusable": {
                str(gen): list(slots) for gen, slots in sorted(self.non_reusable.items())
            },
            "consumptions": {
                key: value.as_dict() for key, value in sorted(self.consumptions.items())
            },
            "findings": [finding.as_dict() for finding in self.findings],
            "shortest_ambiguity": (
                self.shortest_ambiguity.as_dict()
                if self.shortest_ambiguity is not None
                else None
            ),
            "independence_reasons": [
                {"a": a, "b": b, "reasons": list(reasons)}
                for (a, b), reasons in sorted(self.independence_reasons.items())
            ],
            "clean": self.clean,
        }


def _candidate_witnesses(
    records: Sequence[Record],
    consumptions_by_slot: Mapping[str, Consumption],
    seals_by_id: Mapping[str, set[str]],
    by_id: Mapping[str, Record],
) -> list[Finding]:
    witnesses: list[Finding] = []

    # 1. Double consumption: one commitment, two distinct seal ids.
    for consumption in consumptions_by_slot.values():
        if len(consumption.seal_ids) > 1:
            witnesses.append(
                Finding(
                    code="double-consume",
                    severity="violation",
                    message=(
                        f"commitment {consumption.slot.key()} consumed by "
                        f"{len(consumption.seal_ids)} distinct seals: "
                        f"{', '.join(consumption.seal_ids)}"
                    ),
                    record_ids=consumption.record_ids,
                    slot=consumption.slot,
                )
            )

    # 2. Seal reuse: one seal id spread over distinct commitments.
    for seal_id, slots in seals_by_id.items():
        if len(slots) > 1:
            reuses = sorted(
                record.id
                for record in records
                if record.kind == "seal" and record.seal == seal_id
            )
            witnesses.append(
                Finding(
                    code="seal-reuse",
                    severity="violation",
                    message=(
                        f"seal {seal_id!r} appears on {len(slots)} distinct "
                        f"commitments: {', '.join(sorted(slots))}"
                    ),
                    record_ids=tuple(reuses),
                )
            )

    # 3. Consumption / cancellation conflict on the same commitment.
    cancelled_slots: dict[str, list[Record]] = {}
    for record in records:
        if record.kind == "cancel" and record.received:
            cancelled_slots.setdefault(record.slot.key(), []).append(record)
    for key, cancels in cancelled_slots.items():
        consumption = consumptions_by_slot.get(key)
        if consumption is None:
            continue
        cancel_ids = tuple(record.id for record in cancels)
        conflicting = tuple(dict.fromkeys(consumption.record_ids + cancel_ids))
        witnesses.append(
            Finding(
                code="consume-cancel-conflict",
                severity="ambiguity",
                message=(
                    f"commitment {key} is both consumed "
                    f"({', '.join(consumption.seal_ids)}) and cancelled "
                    f"({', '.join(cancel_ids)})"
                ),
                record_ids=conflicting,
                slot=consumption.slot,
            )
        )

    # 4. Cross-generation cancellation: a received cancel whose targeted seal
    #    was consumed under a commitment in a *different* generation.  The
    #    cancellation is recorded under another generation's slot, so it can
    #    neither be matched by slot nor trusted to belong to that version.
    seals_by_seal_id: dict[str, list[Record]] = {}
    for record in records:
        if record.kind == "seal" and record.seal:
            seals_by_seal_id.setdefault(record.seal, []).append(record)
    for record in records:
        if record.kind != "cancel" or not record.received or not record.seal:
            continue
        targets = [
            seal_record
            for seal_record in seals_by_seal_id.get(record.seal, [])
            if seal_record.generation != record.generation
        ]
        if not targets:
            continue
        first = min(targets, key=lambda item: item.order_key())
        other_gens = sorted({item.generation for item in targets})
        witnesses.append(
            Finding(
                code="cross-generation-cancel",
                severity="ambiguity",
                message=(
                    f"cancel {record.id} recorded under generation "
                    f"{record.generation} ({record.slot.key()}) targets seal "
                    f"{record.seal!r} consumed under generation(s) "
                    f"{', '.join(str(g) for g in other_gens)} "
                    f"({first.slot.key()})"
                ),
                record_ids=(record.id, first.id),
                slot=first.slot,
            )
        )

    # 5. Same-generation tag alias across distinct commitments.
    tags: dict[tuple[int, str], list[Record]] = {}
    for record in records:
        if record.kind == "reserve":
            tags.setdefault((record.generation, record.tag), []).append(record)
    for (generation, tag), bucket in tags.items():
        slots = {record.slot.key() for record in bucket}
        if len(slots) > 1:
            ids = tuple(record.id for record in sorted(bucket, key=lambda r: r.order_key()))
            witnesses.append(
                Finding(
                    code="tag-alias",
                    severity="ambiguity",
                    message=(
                        f"tag {tag!r} labels {len(slots)} distinct commitments in "
                        f"generation {generation}: {', '.join(sorted(slots))}"
                    ),
                    record_ids=ids,
                )
            )

    return witnesses


def shortest_ambiguity_proof(witnesses: Iterable[Finding]) -> Optional[Finding]:
    """Return the smallest ambiguity witness (cardinality, then ids)."""

    ambiguity = [w for w in witnesses if w.severity == "ambiguity"]
    if not ambiguity:
        return None
    return min(ambiguity, key=lambda w: (len(w.record_ids), w.sort_key()))


def audit(records: Sequence[Record], *, generations: Sequence[int] = ()) -> AuditReport:
    """Run the immutable audit.  Never consults checkpoints.

    ``generations`` is only used to order the per-generation non-reusable
    sets; any generation observed in the records is included regardless.
    """

    records = tuple(sorted(records, key=lambda record: record.order_key()))
    by_slot = group_by_slot(records)
    cons = consumptions(records)
    seals_by_id = seal_id_slots(records)
    by_id = {record.id: record for record in records}

    findings: list[Finding] = []

    # Non-reusable sets per generation.
    non_reusable: dict[int, set[str]] = {}
    for consumption in cons.values():
        non_reusable.setdefault(consumption.slot.generation, set()).add(
            consumption.slot.key()
        )
    for generation in generations:
        non_reusable.setdefault(generation, set())
    ordered_gens = tuple(sorted(non_reusable))

    # Retry notices.
    for consumption in cons.values():
        if consumption.retries:
            findings.append(
                Finding(
                    code="retry",
                    severity="notice",
                    message=(
                        f"commitment {consumption.slot.key()} retried "
                        f"{consumption.retries} time(s) on seal(s) "
                        f"{', '.join(consumption.seal_ids)}"
                    ),
                    record_ids=consumption.record_ids,
                    slot=consumption.slot,
                )
            )

    # Unbacked consumption: a seal with no reservation on its commitment.
    reserved = {
        record.slot.key() for record in records if record.kind == "reserve"
    }
    for consumption in cons.values():
        if consumption.slot.key() not in reserved:
            findings.append(
                Finding(
                    code="unbacked-consume",
                    severity="violation",
                    message=(
                        f"commitment {consumption.slot.key()} consumed without a "
                        f"reservation record"
                    ),
                    record_ids=consumption.record_ids,
                    slot=consumption.slot,
                )
            )

    # Unpublished definite consumptions.
    for record in records:
        if record.kind == "seal" and not record.published:
            findings.append(
                Finding(
                    code="unpublished-seal",
                    severity="notice",
                    message=(
                        f"seal {record.seal!r} on {record.slot.key()} is not "
                        f"published and therefore invisible to observers"
                    ),
                    record_ids=(record.id,),
                    slot=record.slot,
                )
            )

    # Cancellation that was not received (late/never-arrived receipt).
    for record in records:
        if record.kind == "cancel" and not record.received:
            findings.append(
                Finding(
                    code="cancel-not-received",
                    severity="notice",
                    message=(
                        f"cancel {record.id} for seal {record.seal!r} was not "
                        f"received; it cannot be relied on"
                    ),
                    record_ids=(record.id,),
                    slot=record.slot,
                )
            )

    # Independence traps: pairs linked only by a shared allocation source
    # across different stations ("looks independent, shares an allocator").
    reasons: dict[tuple[str, str], tuple[str, ...]] = {}
    slots = sorted({record.slot for record in records})
    for index, first in enumerate(slots):
        for second in slots[index + 1 :]:
            why = link_reasons(first, second)
            if why:
                reasons[(first.key(), second.key())] = why
    # Surface the specific trap where different stations and different
    # sessions/groups are nonetheless linked by the same-generation source.
    for (first_key, second_key), why in reasons.items():
        if why == ("shared-allocation-source",):
            first_records = by_slot.get(first_key, [])
            second_records = by_slot.get(second_key, [])
            stations = {r.station for r in first_records} | {
                r.station for r in second_records
            }
            if len(stations) > 1:
                pair_ids = tuple(
                    record.id
                    for record in sorted(
                        first_records + second_records, key=lambda r: r.order_key()
                    )
                )
                findings.append(
                    Finding(
                        code="shared-allocation-source",
                        severity="ambiguity",
                        message=(
                            f"stations {', '.join(sorted(stations))} appear "
                            f"independent but share allocation source within "
                            f"generation {first.generation}: {first_key} vs "
                            f"{second_key}"
                        ),
                        record_ids=pair_ids,
                    )
                )

    witnesses = _candidate_witnesses(records, cons, seals_by_id, by_id)
    findings.extend(witnesses)

    findings.sort(key=lambda finding: finding.sort_key())
    # The shortest ambiguity proof considers *every* ambiguity-severity finding,
    # including structural ones such as the shared-allocation-source trap.
    shortest = shortest_ambiguity_proof(findings)

    return AuditReport(
        generations=ordered_gens,
        non_reusable={
            generation: tuple(sorted(non_reusable[generation]))
            for generation in ordered_gens
        },
        consumptions=cons,
        findings=tuple(findings),
        shortest_ambiguity=shortest,
        independence_reasons=reasons,
    )
