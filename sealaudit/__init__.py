"""Offline multi-party seal-recovery audit.

Public surface:

* :func:`audit` -- independent (checkpoint-free) audit of immutable records.
* :func:`recover` -- explanation of recoverable checkpoints.
* :func:`enumerate_scenario` -- exhaustive small-case interruption enumeration.
* :func:`replay_cross_generation` -- local replay + measured re-proof.

Nothing here reads or reconstructs key material.
"""

from .audit import (
    AuditReport,
    Finding,
    audit,
    independent,
    link_reasons,
    linked,
)
from .checkpoints import (
    CheckpointExplanation,
    RecoveryReport,
    explain_checkpoint,
    observable_states,
    recover,
)
from .enumerate import (
    Claim,
    ClaimCheck,
    EnumerationLimit,
    EnumerationReport,
    Event,
    OrderingVerdict,
    Scenario,
    Write,
    enumerate_scenario,
    linear_extensions,
    replay_order,
)
from .model import (
    Checkpoint,
    Log,
    Record,
    SchemaError,
    Slot,
    dump_json,
    load_json,
    parse_log,
)
from .replay import (
    CrossGenerationCancel,
    PartitionProof,
    locate_cross_generation_cancels,
    partition_proofs,
    replay_cross_generation,
)
from .scenarios import all_scenarios
from .synthetic import synthetic_log, synthetic_raw

__all__ = [
    "AuditReport",
    "Checkpoint",
    "CheckpointExplanation",
    "Claim",
    "ClaimCheck",
    "CrossGenerationCancel",
    "EnumerationLimit",
    "EnumerationReport",
    "Event",
    "Finding",
    "Log",
    "OrderingVerdict",
    "PartitionProof",
    "Record",
    "RecoveryReport",
    "Scenario",
    "SchemaError",
    "Slot",
    "Write",
    "all_scenarios",
    "audit",
    "dump_json",
    "enumerate_scenario",
    "explain_checkpoint",
    "independent",
    "linear_extensions",
    "link_reasons",
    "linked",
    "load_json",
    "locate_cross_generation_cancels",
    "observable_states",
    "parse_log",
    "partition_proofs",
    "recover",
    "replay_cross_generation",
    "replay_order",
    "synthetic_log",
    "synthetic_raw",
]

__version__ = "0.1.0"
