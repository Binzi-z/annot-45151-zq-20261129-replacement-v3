"""Command-line entry point for the offline seal-recovery audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .audit import audit
from .checkpoints import recover
from .enumerate import enumerate_scenario
from .model import SchemaError, load_json
from .replay import replay_cross_generation
from .report import render
from .scenarios import all_scenarios
from .synthetic import synthetic_log


def _load(args: argparse.Namespace):
    if args.input == "synthetic":
        return synthetic_log()
    return load_json(args.input)


def _cmd_audit(args: argparse.Namespace) -> int:
    log = _load(args)
    report = audit(log.records, generations=log.generations)
    if args.json:
        print(json.dumps(report.as_dict(), ensure_ascii=False, indent=2))
        return 0
    print(f"clean: {report.clean}")
    for generation, slots in report.non_reusable.items():
        print(f"generation {generation} non-reusable: {len(slots)}")
        for slot in slots:
            print(f"  {slot}")
    if report.shortest_ambiguity is not None:
        proof = report.shortest_ambiguity
        print(
            f"shortest ambiguity: {proof.code} "
            f"{list(proof.record_ids)}"
        )
    else:
        print("shortest ambiguity: none")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    log = _load(args)
    report = audit(log.records, generations=log.generations)
    if report.clean:
        print("OK: no violations or ambiguities")
        return 0
    for finding in report.findings:
        print(f"{finding.severity}: {finding.code}: {finding.message}")
    return 1


def _cmd_recover(args: argparse.Namespace) -> int:
    log = _load(args)
    report = recover(log)
    if args.json:
        print(json.dumps(report.as_dict(), ensure_ascii=False, indent=2))
        return 0
    for explanation in report.explanations:
        status = "admissible" if explanation.admissible else "INADMISSIBLE"
        print(f"{explanation.id}: {status}")
        for reason in explanation.reasons:
            print(f"  - {reason}")
    print(f"jointly consistent: {report.joint_consistent}")
    for reason in report.joint_reasons:
        print(f"  - {reason}")
    return 0 if report.joint_consistent else 1


def _cmd_enumerate(args: argparse.Namespace) -> int:
    selected = all_scenarios()
    if args.scenario:
        selected = tuple(s for s in selected if s.name == args.scenario)
        if not selected:
            print(f"unknown scenario: {args.scenario}", file=sys.stderr)
            return 2
    payload = [enumerate_scenario(scenario).as_dict() for scenario in selected]
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        for item in payload:
            print(
                f"{item['scenario']}: {item['orderings']} orderings, "
                f"sound={item['sound_orderings']}, "
                f"safe={item['clean_orderings']}, unsafe={item['unsafe_orderings']}"
            )
    return 0


def _cmd_replay(args: argparse.Namespace) -> int:
    log = _load(args)
    results = replay_cross_generation(log)
    if args.json:
        print(
            json.dumps([item.as_dict() for item in results], ensure_ascii=False, indent=2)
        )
        return 0
    if not results:
        print("no cross-generation cancel located")
        return 0
    for item in results:
        print(
            f"cancel {item.cancel_id} (generation {item.recorded_generation}) "
            f"targets seal {item.target_seal} (generation {item.target_generation})"
        )
        print(f"  shortest proof: {list(item.shortest_proof)}")
        print(f"  re-proof generations: {list(item.reproof_generations)}")
        print(f"  unaffected generations: {list(item.unaffected_generations)}")
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    log = _load(args)
    audit_report = audit(log.records, generations=log.generations)
    recovery = recover(log)
    enumerations = tuple(enumerate_scenario(scenario) for scenario in all_scenarios())
    replays = tuple(replay_cross_generation(log))
    text = render(
        audit_report=audit_report,
        recovery=recovery,
        enumerations=enumerations,
        replays=replays,
    )
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
        print(f"wrote {out_path}")
    else:
        print(text)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sealaudit",
        description="Offline multi-party seal-recovery audit (no key material).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_input(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "input",
            nargs="?",
            default="synthetic",
            help="path to a log JSON, or 'synthetic' for the built-in record",
        )
        p.add_argument("--json", action="store_true", help="emit JSON")

    p_audit = sub.add_parser("audit", help="audit immutable records")
    add_input(p_audit)
    p_audit.set_defaults(func=_cmd_audit)

    p_verify = sub.add_parser("verify", help="exit non-zero on any finding")
    add_input(p_verify)
    p_verify.set_defaults(func=_cmd_verify)

    p_recover = sub.add_parser("recover", help="explain recoverable checkpoints")
    add_input(p_recover)
    p_recover.set_defaults(func=_cmd_recover)

    p_enumerate = sub.add_parser("enumerate", help="enumerate small-case orderings")
    p_enumerate.add_argument("--scenario", help="only this scenario")
    p_enumerate.add_argument("--json", action="store_true")
    p_enumerate.set_defaults(func=_cmd_enumerate)

    p_replay = sub.add_parser("replay", help="locally replay cross-generation cancel")
    add_input(p_replay)
    p_replay.set_defaults(func=_cmd_replay)

    p_report = sub.add_parser("report", help="render a full Markdown report")
    add_input(p_report)
    p_report.add_argument("--out", help="write report here instead of stdout")
    p_report.set_defaults(func=_cmd_report)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except SchemaError as error:
        print(f"invalid input: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
