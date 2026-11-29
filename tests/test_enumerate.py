import unittest

from sealaudit.enumerate import (
    Claim,
    ClaimCheck,
    EnumerationLimit,
    Event,
    Scenario,
    Write,
    enumerate_scenario,
    linear_extensions,
    replay_order,
)
from sealaudit.scenarios import all_scenarios


class LinearExtensionTests(unittest.TestCase):
    def test_respects_precedence(self):
        scenario = Scenario(
            name="chain",
            description="",
            events=(
                Event(id="a", station="A"),
                Event(id="b", station="A", after=("a",)),
                Event(id="c", station="A", after=("b",)),
            ),
            ground_truth=lambda order, pos: frozenset(),
        )
        orders = list(linear_extensions(scenario))
        self.assertEqual(orders, [("a", "b", "c")])

    def test_counts_interleavings(self):
        scenario = Scenario(
            name="two-chains",
            description="",
            events=(
                Event(id="a1", station="A"),
                Event(id="b1", station="B"),
                Event(id="a2", station="A", after=("a1",)),
                Event(id="b2", station="B", after=("b1",)),
            ),
            ground_truth=lambda order, pos: frozenset(),
        )
        # Choose 2 of 4 positions for the A-chain: C(4,2) = 6.
        self.assertEqual(len(list(linear_extensions(scenario))), 6)

    def test_unknown_dependency_rejected(self):
        scenario = Scenario(
            name="bad",
            description="",
            events=(Event(id="a", station="A", after=("ghost",)),),
            ground_truth=lambda order, pos: frozenset(),
        )
        with self.assertRaises(ValueError):
            list(linear_extensions(scenario))

    def test_limit_enforced(self):
        events = tuple(Event(id=f"e{i}", station="A") for i in range(9))
        scenario = Scenario(
            name="too-big",
            description="",
            events=events,
            ground_truth=lambda order, pos: frozenset(),
        )
        with self.assertRaises(EnumerationLimit):
            list(linear_extensions(scenario))


class ReplayOrderTests(unittest.TestCase):
    def test_claim_against_unpublished_view(self):
        slot = "S|g0|v1|src"
        scenario = Scenario(
            name="t",
            description="",
            events=(
                Event(
                    id="w",
                    station="A",
                    write=Write(slot=slot, kind="seal", seal="x", published=False),
                ),
                Event(
                    id="obs",
                    station="O",
                    claim=Claim(slot=slot, state="consumed", observes="published"),
                ),
                Event(
                    id="sig",
                    station="A",
                    claim=Claim(slot=slot, state="consumed", observes="all"),
                ),
            ),
            ground_truth=lambda order, pos: frozenset(),
        )
        order = ("w", "obs", "sig")
        checks = {c.event_id: c for c in replay_order(scenario, order)}
        self.assertFalse(checks["obs"].ok)
        self.assertTrue(checks["sig"].ok)


class ScenarioSuiteTests(unittest.TestCase):
    def test_three_scenarios_present(self):
        names = {s.name for s in all_scenarios()}
        self.assertEqual(
            names,
            {"cancel-before-observe", "shared-allocator", "partial-unpublished"},
        )

    def test_auditor_is_sound_in_every_ordering(self):
        for scenario in all_scenarios():
            report = enumerate_scenario(scenario)
            self.assertEqual(
                report.unsound_orderings,
                0,
                f"auditor misclassified orderings in {scenario.name}",
            )
            self.assertTrue(report.all_sound)

    def test_cancel_scenario_covers_safe_and_unsafe(self):
        report = enumerate_scenario(
            next(s for s in all_scenarios() if s.name == "cancel-before-observe")
        )
        self.assertGreater(report.clean_orderings, 0)
        self.assertGreater(report.unsafe_orderings, 0)

    def test_shared_allocator_flags_every_ordering(self):
        report = enumerate_scenario(
            next(s for s in all_scenarios() if s.name == "shared-allocator")
        )
        self.assertEqual(report.clean_orderings, 0)
        self.assertGreater(report.orderings, 1)

    def test_partial_unpublished_flags_observer_only(self):
        report = enumerate_scenario(
            next(s for s in all_scenarios() if s.name == "partial-unpublished")
        )
        self.assertEqual(report.unsafe_orderings, report.orderings)

    def test_enumeration_report_json_safe(self):
        import json

        for scenario in all_scenarios():
            payload = enumerate_scenario(scenario).as_dict()
            json.dumps(payload)


if __name__ == "__main__":
    unittest.main()
