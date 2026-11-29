import unittest

from sealaudit.checkpoints import (
    CONFLICT,
    explain_checkpoint,
    observable_states,
    recover,
)
from sealaudit.model import Checkpoint, parse_log, parse_record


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
    return parse_record(base, rid)


def cp(cid, after_seq, binding, visible):
    return Checkpoint(
        id=cid,
        after_seq=after_seq,
        request_binding=binding,
        visible=visible,
        published=True,
    )


class ObservableStateTests(unittest.TestCase):
    def test_published_only_hides_unpublished(self):
        records = [
            rec("r", "reserve", seq=1),
            rec("s", "seal", seq=2, seal="a", published=False),
        ]
        states = observable_states(records, position=2)
        self.assertEqual(states["s|g0|v1|src"], "available")

    def test_position_limits_visibility(self):
        records = [
            rec("r", "reserve", seq=1),
            rec("s", "seal", seq=2, seal="a"),
        ]
        before = observable_states(records, position=1)
        after = observable_states(records, position=2)
        self.assertEqual(before["s|g0|v1|src"], "available")
        self.assertEqual(after["s|g0|v1|src"], "consumed")

    def test_consume_and_cancel_is_conflict(self):
        records = [
            rec("r", "reserve", seq=1),
            rec("s", "seal", seq=2, seal="a"),
            rec("c", "cancel", seq=3, seal="a", after_checkpoint="cp", received=True),
        ]
        states = observable_states(records, position=3)
        self.assertEqual(states["s|g0|v1|src"], CONFLICT)


class CheckpointExplanationTests(unittest.TestCase):
    def setUp(self):
        self.records = [
            rec("r", "reserve", seq=1, request="req-1"),
            rec("s", "seal", seq=2, seal="seal-1", request="req-1"),
        ]

    def test_admissible_when_binding_and_visible_match(self):
        explanation = explain_checkpoint(
            cp("cp1", 2, "req-1", {"state": "consumed", "seal": "seal-1"}),
            self.records,
        )
        self.assertTrue(explanation.admissible)
        self.assertTrue(explanation.request_bound)
        self.assertTrue(explanation.response_visible)

    def test_inadmissible_when_state_wrong(self):
        explanation = explain_checkpoint(
            cp("cp1", 2, "req-1", {"state": "available"}),
            self.records,
        )
        self.assertFalse(explanation.admissible)
        self.assertFalse(explanation.response_visible)

    def test_inadmissible_when_binding_unknown(self):
        explanation = explain_checkpoint(
            cp("cp1", 2, "no-such-request", {"state": "consumed"}),
            self.records,
        )
        self.assertFalse(explanation.admissible)
        self.assertFalse(explanation.request_bound)

    def test_inadmissible_when_seal_wrong(self):
        explanation = explain_checkpoint(
            cp("cp1", 2, "req-1", {"seal": "seal-9"}),
            self.records,
        )
        self.assertFalse(explanation.response_visible)

    def test_checkpoint_does_not_change_immutable_audit(self):
        # The audit result over records is independent of any checkpoint.
        from sealaudit.audit import audit

        before = audit(self.records).as_dict()
        _ = recover(
            parse_log(
                {
                    "stations": ["A"],
                    "records": [
                        {
                            "id": "r",
                            "kind": "reserve",
                            "station": "A",
                            "session": "s",
                            "group": 0,
                            "generation": 1,
                            "source": "src",
                            "tag": "t",
                            "seq": 1,
                            "request": "req-1",
                        },
                        {
                            "id": "s",
                            "kind": "seal",
                            "station": "A",
                            "session": "s",
                            "group": 0,
                            "generation": 1,
                            "source": "src",
                            "tag": "t",
                            "seq": 2,
                            "seal": "seal-1",
                            "request": "req-1",
                        },
                    ],
                    "checkpoints": [
                        {
                            "id": "cp1",
                            "after_seq": 2,
                            "request_binding": "req-1",
                            "visible": {"state": "available"},
                        }
                    ],
                }
            )
        )
        after = audit(self.records).as_dict()
        self.assertEqual(before, after)


class JointRecoveryTests(unittest.TestCase):
    def test_multiple_checkpoints_jointly_explained(self):
        raw = {
            "stations": ["A"],
            "records": [
                {
                    "id": "r",
                    "kind": "reserve",
                    "station": "A",
                    "session": "s",
                    "group": 0,
                    "generation": 1,
                    "source": "src",
                    "tag": "t",
                    "seq": 1,
                    "request": "req",
                },
                {
                    "id": "s",
                    "kind": "seal",
                    "station": "A",
                    "session": "s",
                    "group": 0,
                    "generation": 1,
                    "source": "src",
                    "tag": "t",
                    "seq": 2,
                    "seal": "seal-1",
                    "request": "req",
                },
            ],
            "checkpoints": [
                {
                    "id": "cp1",
                    "after_seq": 1,
                    "request_binding": "req",
                    "visible": {"state": "available"},
                },
                {
                    "id": "cp2",
                    "after_seq": 2,
                    "request_binding": "req",
                    "visible": {"state": "consumed", "seal": "seal-1"},
                },
            ],
        }
        report = recover(parse_log(raw))
        self.assertEqual(len(report.explanations), 2)
        self.assertTrue(all(e.admissible for e in report.explanations))
        self.assertTrue(report.joint_consistent)

    def test_contradicting_checkpoints_inconsistent(self):
        raw = {
            "stations": ["A"],
            "records": [
                {
                    "id": "r",
                    "kind": "reserve",
                    "station": "A",
                    "session": "s",
                    "group": 0,
                    "generation": 1,
                    "source": "src",
                    "tag": "t",
                    "seq": 1,
                    "request": "req",
                }
            ],
            "checkpoints": [
                {
                    "id": "cp1",
                    "after_seq": 1,
                    "request_binding": "req",
                    "visible": {"state": "available"},
                },
                {
                    "id": "cp2",
                    "after_seq": 1,
                    "request_binding": "req",
                    "visible": {"state": "consumed"},
                },
            ],
        }
        report = recover(parse_log(raw))
        self.assertFalse(report.joint_consistent)


if __name__ == "__main__":
    unittest.main()
