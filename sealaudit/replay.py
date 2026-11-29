"""Local replay of one cross-generation cancel, with measured re-proof.

Given the larger synthetic log we:

1. locate the *cross-generation cancel* -- a received cancel whose targeted
   seal was consumed under a different generation (found by the immutable
   audit as a ``cross-generation-cancel`` ambiguity);
2. replay it **locally**: build the minimal window of records that actually
   proves the ambiguity (the cancel, the targeted seal consumption, and the
   reservations those records depend on) and re-run the immutable audit on that
   window alone;
3. **measure** the partition impact: partition the whole log by generation
   ("各版本"), summarise each partition's non-reusable set and finding codes,
   then re-summarise with the cross-generation cancel removed.  Partitions
   whose summary changes are exactly the partitions that must be re-proved;
   the rest keep their prior proof.

A partition is also reported as *closed* when no record in it shares a session
or control group with a record in another generation.  An unclosed partition's
local proof relies on a cross-generation link, so even if its summary is
unchanged it can only be trusted as part of the global proof.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional, Sequence

from .audit import AuditReport, audit
from .model import Log, Record


@dataclass(frozen=True)
class PartitionProof:
    generation: int
    record_ids: tuple[str, ...]
    non_reusable: tuple[str, ...]
    finding_codes: tuple[str, ...]
    clean: bool
    closed: bool
    linked_generations: tuple[int, ...]

    def summary(self) -> tuple[tuple[str, ...], tuple[str, ...], bool]:
        return (self.non_reusable, self.finding_codes, self.clean)

    def as_dict(self) -> dict[str, Any]:
        return {
            "generation": self.generation,
            "record_ids": list(self.record_ids),
            "non_reusable": list(self.non_reusable),
            "finding_codes": list(self.finding_codes),
            "clean": self.clean,
            "closed": self.closed,
            "linked_generations": list(self.linked_generations),
        }


def _partition_closure(
    report: AuditReport, generation: int, by_id: Mapping[str, Record]
) -> tuple[bool, tuple[int, ...]]:
    """A partition is closed when its failures reference records inside it.

    Only non-notice findings count as failures.  A failure that cites a record
    from another generation makes the partition *open*: its local proof depends
    on records it does not own, so it can only be trusted globally.
    """

    linked_gens: set[int] = set()
    for finding in report.findings:
        if finding.severity == "notice":
            continue
        generations = {
            by_id[record_id].generation
            for record_id in finding.record_ids
            if record_id in by_id
        }
        if not generations and finding.slot is not None:
            generations = {finding.slot.generation}
        if generation in generations and (generations - {generation}):
            linked_gens |= generations - {generation}
    return (not linked_gens, tuple(sorted(linked_gens)))


def partition_proofs(
    records: Sequence[Record], *, include: Optional[set[str]] = None
) -> dict[int, PartitionProof]:
    """Summarise the audit per generation.

    ``include`` optionally restricts to a subset of record ids (used to model
    removing the cross-generation cancel without touching the log).
    """

    selected = [
        record
        for record in records
        if include is None or record.id in include
    ]
    report = audit(selected)
    by_id = {record.id: record for record in selected}

    generations = sorted({record.generation for record in selected})
    proofs: dict[int, PartitionProof] = {}
    for generation in generations:
        gen_records = [record for record in selected if record.generation == generation]
        closed, linked_gens = _partition_closure(report, generation, by_id)
        non_reusable = report.non_reusable.get(generation, ())
        codes = _severity_codes(report, generation, by_id)
        clean = not codes
        proofs[generation] = PartitionProof(
            generation=generation,
            record_ids=tuple(sorted(record.id for record in gen_records)),
            non_reusable=non_reusable,
            finding_codes=codes,
            clean=clean,
            closed=closed,
            linked_generations=linked_gens,
        )
    return proofs


@dataclass(frozen=True)
class CrossGenerationCancel:
    """One located cross-generation cancel and its measured replay impact."""

    cancel_id: str
    target_seal: str
    recorded_generation: int
    target_generation: int
    shortest_proof: tuple[str, ...]
    local_window: tuple[str, ...]
    local_findings: tuple[dict[str, Any], ...]
    local_ambiguity: Optional[dict[str, Any]]
    reproof_generations: tuple[int, ...]
    unaffected_generations: tuple[int, ...]
    reproof_detail: tuple[dict[str, Any], ...]
    baseline_partitions: Mapping[int, PartitionProof]
    replayed_partitions: Mapping[int, PartitionProof]

    def as_dict(self) -> dict[str, Any]:
        return {
            "cancel_id": self.cancel_id,
            "target_seal": self.target_seal,
            "recorded_generation": self.recorded_generation,
            "target_generation": self.target_generation,
            "shortest_proof": list(self.shortest_proof),
            "local_window": list(self.local_window),
            "local_findings": list(self.local_findings),
            "local_ambiguity": self.local_ambiguity,
            "reproof_generations": list(self.reproof_generations),
            "unaffected_generations": list(self.unaffected_generations),
            "reproof_detail": list(self.reproof_detail),
            "baseline_partitions": {
                str(gen): proof.as_dict()
                for gen, proof in sorted(self.baseline_partitions.items())
            },
            "replayed_partitions": {
                str(gen): proof.as_dict()
                for gen, proof in sorted(self.replayed_partitions.items())
            },
        }


def _local_window(
    records: Sequence[Record], cancel: Record, target_seal: Record
) -> list[Record]:
    """Minimal records that prove the ambiguity without spurious findings.

    The cancel, the targeted consumption, and their reservations.  This keeps a
    local re-audit from reporting an ``unbacked-consume`` that is only an
    artefact of truncating the log.
    """

    window_ids = {cancel.id, target_seal.id}
    slots = {cancel.slot.key(), target_seal.slot.key()}
    for record in records:
        if record.kind == "reserve" and record.slot.key() in slots:
            window_ids.add(record.id)
    return sorted(
        (record for record in records if record.id in window_ids),
        key=lambda record: record.order_key(),
    )


def _severity_codes(report: AuditReport, generation: int, by_id: Mapping[str, Record]) -> tuple[str, ...]:
    """Finding codes at generation, excluding notices (which are not failures)."""

    codes: set[str] = set()
    for finding in report.findings:
        if finding.severity == "notice":
            continue
        generations: set[int] = set()
        for record_id in finding.record_ids:
            record = by_id.get(record_id)
            if record is not None:
                generations.add(record.generation)
        if not generations and finding.slot is not None:
            generations.add(finding.slot.generation)
        if generation in generations:
            codes.add(finding.code)
    return tuple(sorted(codes))


def locate_cross_generation_cancels(log: Log) -> list[tuple[Record, Record]]:
    """Return ``(cancel, targeted_seal)`` pairs spanning generations.

    One pair per cancel record: the earliest targeted consumption is kept so a
    retried consumption does not multiply the replay.
    """

    seals_by_id: dict[str, list[Record]] = {}
    for record in log.records:
        if record.kind == "seal" and record.seal:
            seals_by_id.setdefault(record.seal, []).append(record)
    pairs: list[tuple[Record, Record]] = []
    for record in sorted(log.records, key=lambda item: item.order_key()):
        if record.kind != "cancel" or not record.received or not record.seal:
            continue
        targets = [
            seal_record
            for seal_record in seals_by_id.get(record.seal, [])
            if seal_record.generation != record.generation
        ]
        if targets:
            pairs.append((record, min(targets, key=lambda item: item.order_key())))
    return pairs


def replay_cross_generation(log: Log) -> list[CrossGenerationCancel]:
    """Locate every cross-generation cancel and measure its replay impact."""

    results: list[CrossGenerationCancel] = []
    replayed_partitions = partition_proofs(log.records)

    for cancel, target_seal in locate_cross_generation_cancels(log):
        window = _local_window(log.records, cancel, target_seal)
        local_report = audit(window)
        local_findings = [finding.as_dict() for finding in local_report.findings]
        local_ambiguity = (
            local_report.shortest_ambiguity.as_dict()
            if local_report.shortest_ambiguity is not None
            else None
        )

        # Baseline = the log with this cancel removed; replayed = full log.
        remaining = [record for record in log.records if record.id != cancel.id]
        baseline = partition_proofs(remaining)
        after = partition_proofs(log.records)

        reproof: list[int] = []
        unaffected: list[int] = []
        detail: list[dict[str, Any]] = []
        for generation in sorted(set(baseline) | set(after)):
            before_proof = baseline.get(generation)
            after_proof = after.get(generation)
            before_summary = before_proof.summary() if before_proof else None
            after_summary = after_proof.summary() if after_proof else None
            changed = before_summary != after_summary
            if changed:
                reproof.append(generation)
            else:
                unaffected.append(generation)
            detail.append(
                {
                    "generation": generation,
                    "changed": changed,
                    "before": (
                        {
                            "non_reusable": list(before_proof.non_reusable),
                            "finding_codes": list(before_proof.finding_codes),
                            "clean": before_proof.clean,
                        }
                        if before_proof
                        else None
                    ),
                    "after": (
                        {
                            "non_reusable": list(after_proof.non_reusable),
                            "finding_codes": list(after_proof.finding_codes),
                            "clean": after_proof.clean,
                        }
                        if after_proof
                        else None
                    ),
                }
            )

        results.append(
            CrossGenerationCancel(
                cancel_id=cancel.id,
                target_seal=target_seal.seal or "",
                recorded_generation=cancel.generation,
                target_generation=target_seal.generation,
                shortest_proof=(cancel.id, target_seal.id),
                local_window=tuple(record.id for record in window),
                local_findings=tuple(local_findings),
                local_ambiguity=local_ambiguity,
                reproof_generations=tuple(reproof),
                unaffected_generations=tuple(unaffected),
                reproof_detail=tuple(detail),
                baseline_partitions=baseline,
                replayed_partitions=after,
            )
        )
    return results
