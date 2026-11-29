import unittest

from sealaudit.audit import audit
from sealaudit.cli import main
from sealaudit.replay import (
    locate_cross_generation_cancels,
    partition_proofs,
    replay_cross_generation,
)
from sealaudit.synthetic import synthetic_log, synthetic_raw


class SyntheticLogTests(unittest.TestCase):
    def test_generator_is_deterministic(self):
        self.assertEqual(synthetic_raw(), synthetic_raw())

    def test_no_secret_like_fields(self):
        raw = synthetic_raw()
        text = repr(raw).lower()
        for marker in ("private", "secret", "-----begin"):
            self.assertNotIn(marker, text)

    def test_has_five_generations(self):
        log = synthetic_log()
        self.assertEqual(log.generations, (1, 2, 3, 4, 5))

    def test_audit_finds_expected_violations(self):
        report = audit(synthetic_log().records, generations=[1, 2, 3])
        codes = {f.code for f in report.findings}
        self.assertIn("double-consume", codes)
        self.assertIn("cross-generation-cancel", codes)
        self.assertIn("retry", codes)
        self.assertIn("unpublished-seal", codes)


class CrossGenerationReplayTests(unittest.TestCase):
    def setUp(self):
        self.log = synthetic_log()

    def test_one_cross_generation_cancel_located(self):
        pairs = locate_cross_generation_cancels(self.log)
        self.assertEqual(len(pairs), 1)
        cancel, target = pairs[0]
        self.assertEqual(cancel.generation, 2)
        self.assertEqual(target.generation, 1)

    def test_local_window_proves_ambiguity(self):
        replay = replay_cross_generation(self.log)[0]
        self.assertIn(replay.cancel_id, replay.local_window)
        codes = {finding["code"] for finding in replay.local_findings}
        self.assertIn("cross-generation-cancel", codes)

    def test_shortest_proof_is_two_records(self):
        replay = replay_cross_generation(self.log)[0]
        self.assertEqual(len(replay.shortest_proof), 2)

    def test_reproof_partitions_measured(self):
        replay = replay_cross_generation(self.log)[0]
        self.assertEqual(set(replay.reproof_generations), {1, 2})
        self.assertEqual(set(replay.unaffected_generations), {3, 4, 5})

    def test_unaffected_generations_closed(self):
        proofs = partition_proofs(self.log.records)
        for generation in (3, 4, 5):
            self.assertTrue(proofs[generation].closed)
            self.assertTrue(proofs[generation].clean)
        self.assertFalse(proofs[1].closed)
        self.assertFalse(proofs[2].closed)

    def test_replay_json_safe(self):
        import json

        json.dumps([r.as_dict() for r in replay_cross_generation(self.log)])


class CliTests(unittest.TestCase):
    def test_verify_returns_nonzero_on_findings(self):
        self.assertEqual(main(["verify"]), 1)

    def test_audit_runs(self):
        self.assertEqual(main(["audit"]), 0)

    def test_enumerate_runs(self):
        self.assertEqual(main(["enumerate"]), 0)

    def test_replay_runs(self):
        self.assertEqual(main(["replay"]), 0)

    def test_recover_returns_nonzero_for_bad_checkpoint(self):
        # The synthetic log deliberately contains an inadmissible checkpoint.
        self.assertEqual(main(["recover"]), 1)

    def test_verify_clean_log(self):
        import json
        import tempfile
        from pathlib import Path

        clean = {
            "stations": ["A"],
            "generations": [1],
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
                    "verified": True,
                },
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "clean.json"
            path.write_text(json.dumps(clean), encoding="utf-8")
            self.assertEqual(main(["verify", str(path)]), 0)


if __name__ == "__main__":
    unittest.main()
