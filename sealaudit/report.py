"""Markdown rendering of the complete audit run."""

from __future__ import annotations

from typing import Any

from .audit import AuditReport
from .checkpoints import RecoveryReport
from .enumerate import EnumerationReport
from .replay import CrossGenerationCancel


def _finding_line(finding: Any) -> str:
    ids = ", ".join(f"`{rid}`" for rid in finding.record_ids) or "-"
    return f"- **{finding.severity}/{finding.code}** {finding.message} ({ids})"


def render(
    *,
    audit_report: AuditReport,
    recovery: RecoveryReport | None,
    enumerations: tuple[EnumerationReport, ...],
    replays: tuple[CrossGenerationCancel, ...],
    title: str = "Seal-recovery audit",
) -> str:
    lines: list[str] = []
    push = lines.append

    push(f"# {title}")
    push("")
    push(
        "Fully offline audit over public commitment tags, fictional seal ids and "
        "boolean verification outcomes. No key material is read, stored or "
        "reconstructed."
    )
    push("")

    # --- Findings ---------------------------------------------------------
    push("## Findings")
    push("")
    if audit_report.findings:
        for finding in audit_report.findings:
            push(_finding_line(finding))
    else:
        push("- none")
    push("")

    push(
        f"Clean: **{audit_report.clean}** -- "
        f"{len(audit_report.violations)} violation(s), "
        f"{len(audit_report.ambiguities)} ambiguity(ies)."
    )
    push("")

    # --- Non-reusable sets per generation ---------------------------------
    push("## Non-reusable commitment sets per generation")
    push("")
    if audit_report.non_reusable:
        for generation, slots in audit_report.non_reusable.items():
            push(f"- Generation **{generation}**:")
            if slots:
                for slot in slots:
                    push(f"  - `{slot}`")
            else:
                push("  - (none)")
    else:
        push("- (none)")
    push("")

    # --- Shortest ambiguity proof -----------------------------------------
    push("## Shortest ambiguity proof")
    push("")
    if audit_report.shortest_ambiguity is not None:
        proof = audit_report.shortest_ambiguity
        push(
            f"`{proof.code}` with {len(proof.record_ids)} record(s): "
            + ", ".join(f"`{rid}`" for rid in proof.record_ids)
        )
        push("")
        push(f"> {proof.message}")
    else:
        push("No ambiguity found; nothing to prove.")
    push("")
    push(
        "This proof is derived from immutable records only and does not depend "
        "on any recoverable checkpoint."
    )
    push("")

    # --- Independence reasons ---------------------------------------------
    push("## Independence")
    push("")
    push(
        "Independence is decided by shared session scope, participant control "
        "group, or same-generation allocation source. Tags are ignored."
    )
    push("")
    if audit_report.independence_reasons:
        for (first, second), reasons in sorted(audit_report.independence_reasons.items()):
            push(f"- `{first}` vs `{second}`: {', '.join(reasons)}")
    else:
        push("- all commitments are independent")
    push("")

    # --- Checkpoints ------------------------------------------------------
    if recovery is not None:
        push("## Recoverable checkpoints (request binding + visible response)")
        push("")
        for explanation in recovery.explanations:
            status = "ADMISSIBLE" if explanation.admissible else "INADMISSIBLE"
            push(f"- **{explanation.id}**: {status}")
            push(
                f"  - request bound: {explanation.request_bound}; "
                f"response visible: {explanation.response_visible}"
            )
            push(
                f"  - claimed state/seal: {explanation.claimed_state!r}/"
                f"{explanation.claimed_seal!r}; visible state/seal: "
                f"{explanation.actual_state!r}/{explanation.actual_seal!r}"
            )
            for reason in explanation.reasons:
                push(f"  - reason: {reason}")
        push("")
        push(f"Jointly consistent: **{recovery.joint_consistent}**")
        for reason in recovery.joint_reasons:
            push(f"- {reason}")
        push("")
        push(
            "Checkpoints are explanatory only: the audit verdict above was "
            "computed without them."
        )
        push("")

    # --- Small-case enumeration -------------------------------------------
    push("## Small-case exhaustive enumeration (two-machine interruption)")
    push("")
    for enumeration in enumerations:
        push(f"### `{enumeration.scenario}`")
        push("")
        push(enumeration.description)
        push("")
        push(
            f"- orderings: {enumeration.orderings}; auditor sound: "
            f"{enumeration.sound_orderings}; misclassified: "
            f"{enumeration.unsound_orderings}"
        )
        push(
            f"- safe orderings: {enumeration.clean_orderings}; unsafe: "
            f"{enumeration.unsafe_orderings}"
        )
        if enumeration.notes:
            for note in enumeration.notes:
                push(f"- {note}")
        if enumeration.sample_good:
            push(
                "- example safe order: "
                + " -> ".join(enumeration.sample_good[0])
            )
        if enumeration.sample_bad:
            push(
                "- example unsafe order: "
                + " -> ".join(enumeration.sample_bad[0])
            )
        push("")

    # --- Larger replay ----------------------------------------------------
    push("## Larger synthetic record: cross-generation cancel replay")
    push("")
    if not replays:
        push("- no cross-generation cancel located")
    for replay in replays:
        push(f"### cancel `{replay.cancel_id}`")
        push("")
        push(
            f"- recorded under generation {replay.recorded_generation}, targets "
            f"seal `{replay.target_seal}` consumed under generation "
            f"{replay.target_generation}"
        )
        push(
            "- shortest proof: "
            + ", ".join(f"`{rid}`" for rid in replay.shortest_proof)
        )
        push(
            "- local replay window: "
            + ", ".join(f"`{rid}`" for rid in replay.local_window)
        )
        push(
            "- local finding codes: "
            + (", ".join(item["code"] for item in replay.local_findings) or "none")
        )
        push(
            f"- partitions needing re-proof: {list(replay.reproof_generations)}; "
            f"unaffected: {list(replay.unaffected_generations)}"
        )
        for detail in replay.reproof_detail:
            mark = "RE-PROVE" if detail["changed"] else "unaffected"
            push(
                f"  - generation {detail['generation']}: {mark}"
            )
        push("")

    return "\n".join(lines).rstrip() + "\n"
