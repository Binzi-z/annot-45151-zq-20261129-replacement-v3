"""The three mandated small scenarios, as interruption/recovery event DAGs.

Each scenario models two stations interrupted and then restored.  The DAG fixes
only what the protocol guarantees; the enumerator explores every other
interleaving, audits each claim, and compares the auditor against an explicit
ground-truth predicate for that ordering.

Scenarios
---------
``cancel-before-observe``
    A reserves, is interrupted and restored, then consumes.  A late cancel
    receipt for the same seal may land before or after the ``consumed`` claim.
    The ``consumed`` claim is a *stale* claim -- a violation -- exactly when the
    cancel is already observable at claim time.  The enumeration shows both the
    safe interleaving (cancel after the claim) and the unsafe ones.

``shared-allocator``
    Stations A and B differ in session and control group, so a naive check
    calls them independent, but both commitments use allocation source
    ``src-shared`` within generation 1.  The independence claim is therefore
    false in every ordering; the ground truth confirms the auditor flags it in
    all of them (the link is order-stable).

``partial-unpublished``
    B consumes a seal that is never published.  The *observer* claim of
    ``consumed`` contradicts the published view in every ordering, while the
    *signer* claim (all-records view) is always legitimate -- the auditor must
    flag exactly the observer claim and never the signer's.
"""
from __future__ import annotations

from typing import Mapping

from .enumerate import Claim, Event, Scenario, Write


def _cancel_ground_truth(
    order: tuple[str, ...], pos: Mapping[str, int]
) -> frozenset:
    # The consumed claim is checked against the *published* view.  It sees a
    # "conflict" (consumed + cancelled) when the cancel write precedes it, so
    # it is a violation precisely when the cancel lands before the claim.
    if pos["cancel-1"] < pos["a-claim-consumed"]:
        return frozenset({"a-claim-consumed"})
    return frozenset()


def cancel_before_observe() -> Scenario:
    slot = "S1|g0|v1|src-a"
    return Scenario(
        name="cancel-before-observe",
        description=(
            "Two-station interruption and restore; a late cancel for seal-1 "
            "may be observed before or after the consumption claim."
        ),
        events=(
            Event(
                id="a-reserve",
                station="A",
                write=Write(slot=slot, kind="reserve", seal="seal-1", published=True),
            ),
            Event(id="a-interrupt", station="A", after=("a-reserve",)),
            Event(id="a-restore", station="A", after=("a-interrupt",)),
            Event(
                id="a-consume",
                station="A",
                after=("a-restore",),
                write=Write(slot=slot, kind="seal", seal="seal-1", published=True),
            ),
            Event(
                id="cancel-1",
                station="B",
                after=("a-reserve",),
                write=Write(
                    slot=slot,
                    kind="cancel",
                    seal="seal-1",
                    published=True,
                    received=True,
                ),
            ),
            Event(
                id="a-claim-consumed",
                station="A",
                after=("a-consume",),
                claim=Claim(
                    slot=slot, state="consumed", seal="seal-1", observes="published"
                ),
            ),
        ),
        ground_truth=_cancel_ground_truth,
        notes=(
            "safe orderings: the cancel lands after the consumption claim;",
            "unsafe orderings: the cancel is already visible when 'consumed' is "
            "asserted, so the claim is stale.",
        ),
    )


def _shared_ground_truth(
    order: tuple[str, ...], pos: Mapping[str, int]
) -> frozenset:
    # The independence claim is false in every ordering: the two slots share
    # an allocation source inside generation 1.
    return frozenset({"a-claim-independent"})


def shared_allocator() -> Scenario:
    slot_a = "SA|g0|v1|src-shared"
    slot_b = "SB|g1|v1|src-shared"
    return Scenario(
        name="shared-allocator",
        description=(
            "Stations A and B differ in session and control group but share "
            "allocation source src-shared within generation 1: they look "
            "independent yet are linked."
        ),
        events=(
            Event(
                id="a-reserve",
                station="A",
                write=Write(slot=slot_a, kind="reserve", seal="seal-A", published=True),
            ),
            Event(
                id="b-reserve",
                station="B",
                write=Write(slot=slot_b, kind="reserve", seal="seal-B", published=True),
            ),
            Event(id="a-interrupt", station="A", after=("a-reserve",)),
            Event(id="b-interrupt", station="B", after=("b-reserve",)),
            Event(id="a-restore", station="A", after=("a-interrupt",)),
            Event(id="b-restore", station="B", after=("b-interrupt",)),
            Event(
                id="a-consume",
                station="A",
                after=("a-restore",),
                write=Write(slot=slot_a, kind="seal", seal="seal-A", published=True),
            ),
            Event(
                id="a-claim-independent",
                station="A",
                after=("a-consume",),
                claim=Claim(
                    slot=slot_a,
                    observes="published",
                    treats_independent_with=slot_b,
                ),
            ),
        ),
        ground_truth=_shared_ground_truth,
        notes=(
            "the shared allocation source links the two commitments in every "
            "ordering; differing sessions and groups do not make them "
            "independent.",
        ),
    )


def _partial_unpublished_ground_truth(
    order: tuple[str, ...], pos: Mapping[str, int]
) -> frozenset:
    # The observer (published-only) claim never sees the unpublished seal; the
    # signer (all-records) claim always does, and always follows the write.
    return frozenset({"observer-claim"})


def partial_unpublished() -> Scenario:
    slot = "S2|g1|v2|src-b"
    return Scenario(
        name="partial-unpublished",
        description=(
            "Station B consumes a seal that is never published; an observer "
            "cannot see the consumption even after restore."
        ),
        events=(
            Event(
                id="b-reserve",
                station="B",
                write=Write(slot=slot, kind="reserve", seal="seal-2", published=True),
            ),
            Event(id="b-interrupt", station="B", after=("b-reserve",)),
            Event(id="b-restore", station="B", after=("b-interrupt",)),
            Event(
                id="b-consume-unpublished",
                station="B",
                after=("b-restore",),
                write=Write(slot=slot, kind="seal", seal="seal-2", published=False),
            ),
            Event(
                id="observer-claim",
                station="O",
                after=("b-restore",),
                claim=Claim(
                    slot=slot, state="consumed", seal="seal-2", observes="published"
                ),
            ),
            Event(
                id="signer-claim",
                station="B",
                after=("b-consume-unpublished",),
                claim=Claim(
                    slot=slot, state="consumed", seal="seal-2", observes="all"
                ),
            ),
        ),
        ground_truth=_partial_unpublished_ground_truth,
        notes=(
            "the observer claim is always a violation; the signer claim on the "
            "all-records view is always legitimate.",
        ),
    )


def all_scenarios() -> tuple[Scenario, ...]:
    return (cancel_before_observe(), shared_allocator(), partial_unpublished())
