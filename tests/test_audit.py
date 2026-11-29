import unittest

from sealaudit.audit import audit, independent, linked
from sealaudit.model import Slot


def rec(rid, kind, *, seq, session="s", group=0, generation=1, source="src", **kw):
    base = {
        "id": rid,
        "kind": kind,
        "station": kw.pop("station", "A"),
        "session": session,
        "group": group,
        "generation": generation,
        "source": source,
        "tag": kw.pop("tag", "t"),
        "seq": seq,
    }
    base.update(kw)
    from sealaudit.model import parse_record

    return parse_record(base, rid)


def slot(session="s", group=0, generation=1, source="src"):
    return Slot(session=session, group=group, generation=generation, source=source)


class IndependenceTests(unittest.TestCase):
    def test_shared_session_links(self):
        self.assertTrue(linked(slot(session="x"), slot(session="x", group=5, source="y")))

    def test_shared_group_links(self):
        self.assertTrue(linked(slot(group=1), slot(group=1, session="z", source="q")))

    def test_shared_source_same_generation_links(self):
        self.assertTrue(
            linked(
                slot(session="a", group=0, source="shared"),
                slot(session="b", group=1, source="shared"),
            )
        )

    def test_shared_source_different_generation_independent(self):
        self.assertTrue(
            independent(
                slot(session="a", group=0, generation=1, source="shared"),
                slot(session="b", group=1, generation=2, source="shared"),
            )
        )

    def test_all_different_is_independent(self):
        self.assertTrue(
            independent(
                slot(session="a", group=0, generation=1, source="s1"),
                slot(session="b", group=1, generation=2, source="s2"),
            )
        )


class ConsumptionTests(unittest.TestCase):
    def test_retry_is_not_double_consumption(self):
        records = [
            rec("res", "reserve", seq=1),
            rec("s1", "seal", seq=2, seal="seal-1", verified=True),
            rec("s2", "seal", seq=3, seal="seal-1", verified=True),
        ]
        report = audit(records)
        codes = {f.code for f in report.findings}
        self.assertNotIn("double-consume", codes)
        self.assertIn("retry", codes)
        self.assertTrue(report.clean)

    def test_double_consumption_detected(self):
        records = [
            rec("res", "reserve", seq=1),
            rec("s1", "seal", seq=2, seal="seal-1", verified=True),
            rec("s2", "seal", seq=3, seal="seal-2", verified=True),
        ]
        report = audit(records)
        self.assertFalse(report.clean)
        self.assertIn("double-consume", {f.code for f in report.violations})

    def test_seal_reuse_detected(self):
        records = [
            rec("r1", "reserve", seq=1, source="one"),
            rec("r2", "reserve", seq=2, source="two"),
            rec("s1", "seal", seq=3, seal="seal-X", source="one"),
            rec("s2", "seal", seq=4, seal="seal-X", source="two"),
        ]
        report = audit(records)
        self.assertIn("seal-reuse", {f.code for f in report.violations})

    def test_non_reusable_sets_per_generation(self):
        records = [
            rec("r1", "reserve", seq=1, generation=1),
            rec("s1", "seal", seq=2, seal="a", generation=1),
            rec("r2", "reserve", seq=3, generation=2, session="s2"),
            rec("s2", "seal", seq=4, seal="b", generation=2, session="s2"),
        ]
        report = audit(records, generations=[1, 2])
        self.assertEqual(len(report.non_reusable[1]), 1)
        self.assertEqual(len(report.non_reusable[2]), 1)

    def test_unbacked_consumption_detected(self):
        records = [rec("s1", "seal", seq=1, seal="seal-1", verified=True)]
        report = audit(records)
        self.assertIn("unbacked-consume", {f.code for f in report.violations})


class ShortestAmbiguityTests(unittest.TestCase):
    def test_shortest_proof_prefers_fewer_records(self):
        records = [
            rec("r1", "reserve", seq=1, source="one"),
            rec("r2", "reserve", seq=2, source="two"),
            # double consume: 3 records (res + 2 seals) vs tag alias 2 records
            rec("s1", "seal", seq=3, seal="a", source="one"),
            rec("s2", "seal", seq=4, seal="b", source="one"),
            # tag alias with 2 reserve records on same generation, same tag
            rec("ta1", "reserve", seq=5, tag="dup", source="three", session="t3", group=9),
            rec("ta2", "reserve", seq=6, tag="dup", source="four", session="t4", group=8),
        ]
        report = audit(records)
        proof = report.shortest_ambiguity
        self.assertIsNotNone(proof)
        self.assertEqual(proof.code, "tag-alias")
        self.assertEqual(len(proof.record_ids), 2)

    def test_coincident_tags_across_generations_not_an_alias(self):
        records = [
            rec("r1", "reserve", seq=1, tag="same", generation=1),
            rec("r2", "reserve", seq=2, tag="same", generation=2, source="s2"),
        ]
        report = audit(records)
        self.assertNotIn("tag-alias", {f.code for f in report.findings})

    def test_no_ambiguity_clean(self):
        records = [
            rec("r1", "reserve", seq=1),
            rec("s1", "seal", seq=2, seal="a"),
        ]
        report = audit(records)
        self.assertIsNone(report.shortest_ambiguity)

    def test_shortest_proof_includes_structural_trap(self):
        records = [
            rec(
                "ra",
                "reserve",
                seq=1,
                station="A",
                session="sA",
                group=0,
                source="same-src",
            ),
            rec(
                "rb",
                "reserve",
                seq=2,
                station="B",
                session="sB",
                group=1,
                source="same-src",
            ),
        ]
        report = audit(records)
        self.assertIsNotNone(report.shortest_ambiguity)
        self.assertEqual(report.shortest_ambiguity.code, "shared-allocation-source")
        self.assertEqual(len(report.shortest_ambiguity.record_ids), 2)


class IndependentVerificationTests(unittest.TestCase):
    def test_audit_signature_accepts_records_only(self):
        # The audit must not require checkpoints; a bare record list suffices.
        records = [rec("r1", "reserve", seq=1)]
        report = audit(records)
        self.assertTrue(report.clean)

    def test_consume_cancel_conflict_is_ambiguity(self):
        records = [
            rec("r1", "reserve", seq=1),
            rec("s1", "seal", seq=2, seal="a"),
            rec(
                "c1",
                "cancel",
                seq=3,
                seal="a",
                after_checkpoint="cp",
                received=True,
            ),
        ]
        report = audit(records)
        self.assertIn("consume-cancel-conflict", {f.code for f in report.ambiguities})


class CrossGenerationTests(unittest.TestCase):
    def test_cross_generation_cancel_detected(self):
        records = [
            rec("r1", "reserve", seq=1, generation=1),
            rec("s1", "seal", seq=2, seal="seal-1", generation=1),
            rec(
                "c1",
                "cancel",
                seq=3,
                generation=2,
                session="s2",
                group=1,
                source="src2",
                tag="t2",
                seal="seal-1",
                after_checkpoint="cp",
                received=True,
            ),
        ]
        report = audit(records)
        self.assertIn("cross-generation-cancel", {f.code for f in report.ambiguities})


if __name__ == "__main__":
    unittest.main()
