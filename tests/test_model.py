import json
import tempfile
import unittest
from pathlib import Path

from sealaudit.model import (
    SchemaError,
    Slot,
    dump_json,
    load_json,
    parse_log,
    parse_record,
)


def base_record(**overrides):
    record = {
        "id": "r1",
        "kind": "reserve",
        "station": "A",
        "session": "sess",
        "group": 0,
        "generation": 1,
        "source": "src",
        "tag": "tag",
        "seq": 1,
    }
    record.update(overrides)
    return record


class RecordParsingTests(unittest.TestCase):
    def test_reserve_requires_no_seal(self):
        record = parse_record(base_record(), "r")
        self.assertEqual(record.kind, "reserve")
        self.assertIsNone(record.seal)

    def test_reserve_rejects_seal(self):
        with self.assertRaises(SchemaError):
            parse_record(base_record(seal="seal-1"), "r")

    def test_seal_requires_seal_id(self):
        with self.assertRaises(SchemaError):
            parse_record(base_record(kind="seal"), "r")

    def test_cancel_requires_after_checkpoint_and_received(self):
        with self.assertRaises(SchemaError):
            parse_record(base_record(kind="cancel", seal="seal-1"), "r")
        with self.assertRaises(SchemaError):
            parse_record(
                base_record(
                    kind="cancel", seal="seal-1", after_checkpoint="cp"
                ),
                "r",
            )
        record = parse_record(
            base_record(
                kind="cancel",
                seal="seal-1",
                after_checkpoint="cp",
                received=True,
            ),
            "r",
        )
        self.assertTrue(record.received)

    def test_slot_excludes_tag(self):
        first = parse_record(base_record(tag="one"), "r").slot
        second = parse_record(base_record(tag="two"), "r").slot
        self.assertEqual(first, second)

    def test_slot_identity_fields(self):
        slot = Slot(session="s", group=2, generation=3, source="src")
        self.assertEqual(slot.key(), "s|g2|v3|src")

    def test_unknown_kind_rejected(self):
        with self.assertRaises(SchemaError):
            parse_record(base_record(kind="mystery"), "r")


class SecretRejectionTests(unittest.TestCase):
    def test_rejects_private_key_field(self):
        raw = {"stations": ["A"], "records": [], "private_key": "x"}
        with self.assertRaises(SchemaError):
            parse_log(raw)

    def test_rejects_pem_value(self):
        raw = {
            "stations": ["A"],
            "records": [base_record(note="-----BEGIN RSA PRIVATE KEY-----")],
        }
        with self.assertRaises(SchemaError):
            parse_log(raw)

    def test_rejects_nested_secret(self):
        raw = {
            "stations": ["A"],
            "records": [],
            "checkpoints": [
                {
                    "id": "cp",
                    "after_seq": 0,
                    "request_binding": "r",
                    "visible": {"secret": "abc"},
                }
            ],
        }
        with self.assertRaises(SchemaError):
            parse_log(raw)


class LogParsingTests(unittest.TestCase):
    def test_groups_list_and_mapping(self):
        first = parse_log(
            {
                "stations": ["A", "B"],
                "groups": [0, 1],
                "records": [],
            }
        )
        second = parse_log(
            {
                "stations": ["A", "B"],
                "groups": {"A": 0, "B": 1},
                "records": [],
            }
        )
        self.assertEqual(first.groups, second.groups)

    def test_duplicate_record_id_rejected(self):
        record = base_record()
        with self.assertRaises(SchemaError):
            parse_log({"stations": ["A"], "records": [record, dict(record)]})

    def test_unknown_station_rejected(self):
        with self.assertRaises(SchemaError):
            parse_log(
                {
                    "stations": ["A"],
                    "records": [base_record(station="Z")],
                }
            )

    def test_published_flag_roundtrip(self):
        raw = {
            "stations": ["A"],
            "records": [base_record(published=False)],
        }
        log = parse_log(raw)
        self.assertFalse(log.records[0].published)
        self.assertEqual(len(log.unpublished_records()), 1)

    def test_json_roundtrip(self):
        raw = {
            "stations": ["A"],
            "groups": {"A": 0},
            "generations": [1],
            "ops": ["reserve"],
            "records": [
                base_record(),
                base_record(
                    id="s1",
                    kind="seal",
                    seal="seal-1",
                    seq=2,
                    verified=True,
                    request="req",
                ),
            ],
            "checkpoints": [
                {
                    "id": "cp",
                    "after_seq": 2,
                    "request_binding": "req",
                    "visible": {"state": "consumed", "seal": "seal-1"},
                }
            ],
        }
        log = parse_log(raw)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "log.json"
            dump_json(log, path)
            reloaded = load_json(path)
        self.assertEqual(
            json.dumps(log.as_dict(), sort_keys=True),
            json.dumps(reloaded.as_dict(), sort_keys=True),
        )


if __name__ == "__main__":
    unittest.main()
