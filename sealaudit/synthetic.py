"""Deterministic synthetic log generator for the larger replay case.

Everything is fictional.  The generator is seeded and pure, so the "larger
synthetic record" is reproducible without shipping a binary fixture.  It builds
five generations across four stations, with:

* retries (same seal id, same commitment, repeated) in several generations,
* exactly **one** *cross-generation cancel* -- a received cancel recorded under
  generation 2 that targets a seal consumed in generation 1,
* an unpublished seal on one commitment,
* tags that coincide across generations (to prove tags never decide identity),
* checkpoints mixing correct and deliberately wrong claims.

Records carry only seal ids, public tags and booleans; no secret-like fields.

Layout (``seq`` is global and monotone):

* generation 1 -- A, B, C, D reserve/consume; B double-consumes, C is
  unpublished, A and D retry.
* generation 2 -- A consumes afresh and retries; B consumes; B records the
  cross-generation cancel for generation 1's ``seal-100``.  A's tag here
  deliberately equals A's generation-1 tag.
* generations 3, 4, 5 -- clean partitions (retries only, which are notices),
  used to confirm the audit leaves unaffected partitions alone during replay.
"""
from __future__ import annotations

from typing import Any

from .model import Log, parse_log

# A tag that is *deliberately reused* across generations 1 and 2: identical
# labels, distinct commitments.  Identity must ignore this.
COINCIDENT_TAG = "commit-tag-COINCIDENT"


def synthetic_raw() -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    seq_by_id: dict[str, int] = {}
    seq = 0

    def emit(**fields: Any) -> None:
        nonlocal seq
        seq += 1
        record = {"seq": seq, **fields}
        records.append(record)
        seq_by_id[record["id"]] = seq

    # ---- Generation 1 -----------------------------------------------------
    # Station A, group 0, source src-a1: reserve -> consume -> retry.
    emit(id="g1-a-res", kind="reserve", station="A", session="sess-1", group=0,
         generation=1, source="src-a1", tag="tag-1a")
    emit(id="g1-a-seal-1", kind="seal", station="A", session="sess-1", group=0,
         generation=1, source="src-a1", tag="tag-1a", seal="seal-100",
         verified=True, request="req-g1-a")
    emit(id="g1-a-seal-1-retry", kind="seal", station="A", session="sess-1",
         group=0, generation=1, source="src-a1", tag="tag-1a", seal="seal-100",
         verified=True, request="req-g1-a")

    # Station B, group 1, source src-b1: reserve -> double consumption.
    emit(id="g1-b-res", kind="reserve", station="B", session="sess-1", group=1,
         generation=1, source="src-b1", tag="tag-1b")
    emit(id="g1-b-seal-1", kind="seal", station="B", session="sess-1", group=1,
         generation=1, source="src-b1", tag="tag-1b", seal="seal-200",
         verified=True, request="req-g1-b")
    emit(id="g1-b-seal-2", kind="seal", station="B", session="sess-1", group=1,
         generation=1, source="src-b1", tag="tag-1b", seal="seal-201",
         verified=False, request="req-g1-b")

    # Station C, group 1, source src-c1: unpublished consumption.
    emit(id="g1-c-res", kind="reserve", station="C", session="sess-1", group=1,
         generation=1, source="src-c1", tag="tag-1c")
    emit(id="g1-c-seal-1", kind="seal", station="C", session="sess-1", group=1,
         generation=1, source="src-c1", tag="tag-1c", seal="seal-300",
         verified=True, published=False, request="req-g1-c")

    # Station D, group 0, source src-d1: clean consume with a retry.
    emit(id="g1-d-res", kind="reserve", station="D", session="sess-1", group=0,
         generation=1, source="src-d1", tag="tag-1d")
    emit(id="g1-d-seal-1", kind="seal", station="D", session="sess-1", group=0,
         generation=1, source="src-d1", tag="tag-1d", seal="seal-310",
         verified=True, request="req-g1-d")
    emit(id="g1-d-seal-1-retry", kind="seal", station="D", session="sess-1",
         group=0, generation=1, source="src-d1", tag="tag-1d", seal="seal-310",
         verified=True, request="req-g1-d")

    # ---- Generation 2 -----------------------------------------------------
    # Station A again: new source, a coincidentally identical tag.
    emit(id="g2-a-res", kind="reserve", station="A", session="sess-2", group=0,
         generation=2, source="src-a2", tag=COINCIDENT_TAG)
    emit(id="g2-a-seal-1", kind="seal", station="A", session="sess-2", group=0,
         generation=2, source="src-a2", tag=COINCIDENT_TAG, seal="seal-400",
         verified=True, request="req-g2-a")
    emit(id="g2-a-seal-1-retry", kind="seal", station="A", session="sess-2",
         group=0, generation=2, source="src-a2", tag=COINCIDENT_TAG,
         seal="seal-400", verified=True, request="req-g2-a")

    # Station B: fresh commitment in generation 2.
    emit(id="g2-b-res", kind="reserve", station="B", session="sess-2", group=1,
         generation=2, source="src-b2", tag="tag-2b")
    emit(id="g2-b-seal-1", kind="seal", station="B", session="sess-2", group=1,
         generation=2, source="src-b2", tag="tag-2b", seal="seal-410",
         verified=True, request="req-g2-b")

    # Cross-generation cancel: recorded under generation 2 (on its own receipt
    # slot) but targets the seal-100 consumption that happened in generation 1.
    emit(id="g2-cancel-cross", kind="cancel", station="B", session="sess-2",
         group=1, generation=2, source="src-receipts", tag="tag-receipt",
         seal="seal-100", after_checkpoint="cp-g1-end", received=True)

    # ---- Generation 3 (clean: retries are notices only) -------------------
    emit(id="g3-a-res", kind="reserve", station="A", session="sess-3", group=0,
         generation=3, source="src-a3", tag="tag-3a")
    emit(id="g3-a-seal-1", kind="seal", station="A", session="sess-3", group=0,
         generation=3, source="src-a3", tag="tag-3a", seal="seal-500",
         verified=True, request="req-g3-a")
    emit(id="g3-a-seal-1-retry", kind="seal", station="A", session="sess-3",
         group=0, generation=3, source="src-a3", tag="tag-3a", seal="seal-500",
         verified=True, request="req-g3-a")
    emit(id="g3-c-res", kind="reserve", station="C", session="sess-3", group=1,
         generation=3, source="src-c3", tag="tag-3c")
    emit(id="g3-c-seal-1", kind="seal", station="C", session="sess-3", group=1,
         generation=3, source="src-c3", tag="tag-3c", seal="seal-510",
         verified=True, request="req-g3-c")

    # ---- Generation 4 (clean) ---------------------------------------------
    emit(id="g4-b-res", kind="reserve", station="B", session="sess-4", group=0,
         generation=4, source="src-b4", tag="tag-4b")
    emit(id="g4-b-seal-1", kind="seal", station="B", session="sess-4", group=0,
         generation=4, source="src-b4", tag="tag-4b", seal="seal-600",
         verified=True, request="req-g4-b")
    emit(id="g4-d-res", kind="reserve", station="D", session="sess-4", group=1,
         generation=4, source="src-d4", tag="tag-4d")
    emit(id="g4-d-seal-1", kind="seal", station="D", session="sess-4", group=1,
         generation=4, source="src-d4", tag="tag-4d", seal="seal-610",
         verified=True, request="req-g4-d")

    # ---- Generation 5 (clean) ---------------------------------------------
    emit(id="g5-a-res", kind="reserve", station="A", session="sess-5", group=0,
         generation=5, source="src-a5", tag="tag-5a")
    emit(id="g5-a-seal-1", kind="seal", station="A", session="sess-5", group=0,
         generation=5, source="src-a5", tag="tag-5a", seal="seal-700",
         verified=True, request="req-g5-a")
    emit(id="g5-a-seal-1-retry", kind="seal", station="A", session="sess-5",
         group=0, generation=5, source="src-a5", tag="tag-5a", seal="seal-700",
         verified=True, request="req-g5-a")

    checkpoints = [
        {
            "id": "cp-g1-end",
            "after_seq": seq_by_id["g1-d-seal-1-retry"],
            "request_binding": "req-g1-a",
            "visible": {"state": "consumed", "seal": "seal-100"},
            "published": True,
        },
        {
            "id": "cp-g2-end",
            "after_seq": seq_by_id["g2-cancel-cross"],
            "request_binding": "req-g2-a",
            "visible": {"state": "consumed", "seal": "seal-400"},
            "published": True,
        },
        {
            # Deliberately wrong: claims 'available' for a consumed seal.
            "id": "cp-g3-bad",
            "after_seq": seq_by_id["g3-c-seal-1"],
            "request_binding": "req-g3-a",
            "visible": {"state": "available"},
            "published": True,
        },
    ]

    return {
        "stations": ["A", "B", "C", "D"],
        "groups": {"A": 0, "B": 1, "C": 1, "D": 0},
        "ops": ["reserve", "cancel", "seal", "restore"],
        "generations": [1, 2, 3, 4, 5],
        "records": records,
        "checkpoints": checkpoints,
    }


def synthetic_log() -> Log:
    return parse_log(synthetic_raw())
