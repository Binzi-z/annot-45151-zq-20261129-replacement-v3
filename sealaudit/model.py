"""Immutable data model for the offline multi-party seal-recovery audit.

The exercise keeps exactly three kinds of signer-retained records:

* ``reserve`` -- a commitment reservation (a public ``tag`` bound to a slot),
* ``seal``    -- a *definite* seal consumption (``seal`` id + a verified bool),
* ``cancel``  -- a cancellation receipt that only arrives after a checkpoint.

Everything here is fictional: seal ids, public commitment ``tag`` labels and
booleans that merely record the outcome of a verification.  The tool never
reads, stores or reconstructs key material; :func:`parse_log` refuses input
that looks like it carries secrets.

Identity
--------
A commitment is identified by a :class:`Slot` ``(session, group, generation,
source)``.  The public ``tag`` is *not* part of the identity: the same tag may
coincidentally label two commitments in different generations.  Independence
is therefore decided only from shared session scope, participant control group
and the same-generation allocation source -- never from the tag and never from
the station label.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

KINDS = ("reserve", "seal", "cancel")
STATES = ("available", "consumed", "cancelled")

# Markers that would indicate secret material.  Any such key or value aborts
# parsing outright: the audit must be provably key-free.
_FORBIDDEN_KEY_MARKERS = (
    "private",
    "secret",
    "pem",
    "token",
    "password",
    "passwd",
    "mnemonic",
    "privkey",
    "keymaterial",
    "seedphrase",
)
_FORBIDDEN_VALUE_MARKERS = (
    "-----BEGIN",
    "PRIVATE KEY",
    "SSH-RSA AAAA",
    "SSH-ED25519 AAAA",
)


class SchemaError(ValueError):
    """Raised when an input log is malformed or carries secret-like material."""


def _reject_secrets(obj: Any, path: str = "<root>") -> None:
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            lowered = str(key).lower()
            for marker in _FORBIDDEN_KEY_MARKERS:
                if marker in lowered:
                    raise SchemaError(
                        f"refusing secret-like field {path}.{key!r}"
                    )
            _reject_secrets(value, f"{path}.{key}")
    elif isinstance(obj, (list, tuple)):
        for index, value in enumerate(obj):
            _reject_secrets(value, f"{path}[{index}]")
    elif isinstance(obj, str):
        upper = obj.upper()
        for marker in _FORBIDDEN_VALUE_MARKERS:
            if marker in upper:
                raise SchemaError(f"refusing secret-like value at {path}")


@dataclass(frozen=True, order=True)
class Slot:
    """Identity of a commitment; the public tag is deliberately excluded."""

    session: str
    group: int
    generation: int
    source: str

    def key(self) -> str:
        return f"{self.session}|g{self.group}|v{self.generation}|{self.source}"


def _require_str(data: Mapping[str, Any], name: str, where: str) -> str:
    value = data.get(name)
    if not isinstance(value, str) or not value:
        raise SchemaError(f"{where}: field {name!r} must be a non-empty string")
    return value


def _require_int(data: Mapping[str, Any], name: str, where: str) -> int:
    value = data.get(name)
    if isinstance(value, bool) or not isinstance(value, int):
        raise SchemaError(f"{where}: field {name!r} must be an integer")
    return value


def _optional_bool(data: Mapping[str, Any], name: str, where: str) -> Optional[bool]:
    if name not in data or data[name] is None:
        return None
    value = data[name]
    if not isinstance(value, bool):
        raise SchemaError(f"{where}: field {name!r} must be a boolean")
    return value


def _require_bool(data: Mapping[str, Any], name: str, where: str) -> bool:
    value = _optional_bool(data, name, where)
    if value is None:
        raise SchemaError(f"{where}: field {name!r} is required and must be boolean")
    return value


@dataclass(frozen=True)
class Record:
    """One immutable signer record (reserve, seal or cancel)."""

    id: str
    kind: str
    station: str
    session: str
    group: int
    generation: int
    source: str
    tag: str
    seq: int
    seal: Optional[str] = None
    verified: Optional[bool] = None
    after_checkpoint: Optional[str] = None
    received: Optional[bool] = None
    published: bool = True
    request: Optional[str] = None
    requires: tuple[str, ...] = field(default_factory=tuple)

    @property
    def slot(self) -> Slot:
        return Slot(self.session, self.group, self.generation, self.source)

    def order_key(self) -> tuple[int, str, str]:
        return (self.seq, self.station, self.id)

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "id": self.id,
            "kind": self.kind,
            "station": self.station,
            "session": self.session,
            "group": self.group,
            "generation": self.generation,
            "source": self.source,
            "tag": self.tag,
            "seq": self.seq,
            "published": self.published,
        }
        if self.seal is not None:
            out["seal"] = self.seal
        if self.verified is not None:
            out["verified"] = self.verified
        if self.after_checkpoint is not None:
            out["after_checkpoint"] = self.after_checkpoint
        if self.received is not None:
            out["received"] = self.received
        if self.request is not None:
            out["request"] = self.request
        if self.requires:
            out["requires"] = list(self.requires)
        return out


@dataclass(frozen=True)
class Checkpoint:
    """A *recoverable* (hence mutable, non-independent) checkpoint.

    ``after_seq`` is the log position the checkpoint reflects; every record
    with ``seq <= after_seq`` was issued when the checkpoint was taken.  A
    checkpoint is only admissible when it explains both a valid
    ``request_binding`` and a ``visible`` response that matches what was
    actually observable at that position.
    """

    id: str
    after_seq: int
    request_binding: str
    visible: Mapping[str, Any]
    published: bool = True

    @property
    def claimed_seal(self) -> Optional[str]:
        value = self.visible.get("seal")
        return value if isinstance(value, str) else None

    @property
    def claimed_state(self) -> Optional[str]:
        value = self.visible.get("state")
        return value if isinstance(value, str) else None

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "after_seq": self.after_seq,
            "request_binding": self.request_binding,
            "visible": dict(self.visible),
            "published": self.published,
        }


def parse_record(data: Mapping[str, Any], where: str) -> Record:
    if not isinstance(data, Mapping):
        raise SchemaError(f"{where}: record must be an object")
    kind = _require_str(data, "kind", where)
    if kind not in KINDS:
        raise SchemaError(f"{where}: kind must be one of {KINDS}, got {kind!r}")

    record_id = _require_str(data, "id", where)
    station = _require_str(data, "station", where)
    session = _require_str(data, "session", where)
    source = _require_str(data, "source", where)
    tag = _require_str(data, "tag", where)
    group = _require_int(data, "group", where)
    generation = _require_int(data, "generation", where)
    seq = _require_int(data, "seq", where)

    seal = data.get("seal")
    if seal is not None and (not isinstance(seal, str) or not seal):
        raise SchemaError(f"{where}: field 'seal' must be a non-empty string")
    after_checkpoint = data.get("after_checkpoint")
    if after_checkpoint is not None and not isinstance(after_checkpoint, str):
        raise SchemaError(f"{where}: 'after_checkpoint' must be a string")
    request = data.get("request")
    if request is not None and not isinstance(request, str):
        raise SchemaError(f"{where}: 'request' must be a string")

    requires = data.get("requires", [])
    if not isinstance(requires, (list, tuple)) or not all(
        isinstance(item, str) for item in requires
    ):
        raise SchemaError(f"{where}: 'requires' must be a list of record ids")

    published = data.get("published", True)
    if not isinstance(published, bool):
        raise SchemaError(f"{where}: 'published' must be boolean")

    verified = _optional_bool(data, "verified", where)
    received = _optional_bool(data, "received", where)

    if kind == "seal" and not seal:
        raise SchemaError(f"{where}: seal records require a 'seal' id")
    if kind == "cancel":
        if not seal:
            raise SchemaError(f"{where}: cancel records require a targeted 'seal' id")
        if not after_checkpoint:
            raise SchemaError(
                f"{where}: cancel records require an 'after_checkpoint' id"
            )
        if received is None:
            raise SchemaError(f"{where}: cancel records require 'received' boolean")
    if kind == "reserve" and (seal or after_checkpoint or received is not None):
        raise SchemaError(f"{where}: reserve records carry no seal/checkpoint fields")

    return Record(
        id=record_id,
        kind=kind,
        station=station,
        session=session,
        group=group,
        generation=generation,
        source=source,
        tag=tag,
        seq=seq,
        seal=seal,
        verified=verified,
        after_checkpoint=after_checkpoint,
        received=received,
        published=published,
        request=request,
        requires=tuple(requires),
    )


def parse_checkpoint(data: Mapping[str, Any], where: str) -> Checkpoint:
    if not isinstance(data, Mapping):
        raise SchemaError(f"{where}: checkpoint must be an object")
    checkpoint_id = _require_str(data, "id", where)
    after_seq = _require_int(data, "after_seq", where)
    request_binding = _require_str(data, "request_binding", where)
    visible = data.get("visible", {})
    if not isinstance(visible, Mapping):
        raise SchemaError(f"{where}: 'visible' must be an object")
    state = visible.get("state")
    if state is not None and state not in STATES:
        raise SchemaError(
            f"{where}: visible.state must be one of {STATES}, got {state!r}"
        )
    published = data.get("published", True)
    if not isinstance(published, bool):
        raise SchemaError(f"{where}: 'published' must be boolean")
    return Checkpoint(
        id=checkpoint_id,
        after_seq=after_seq,
        request_binding=request_binding,
        visible=dict(visible),
        published=published,
    )


def _normalise_groups(raw: Any, stations: Sequence[str]) -> dict[str, int]:
    if raw is None:
        return {}
    if isinstance(raw, Mapping):
        out: dict[str, int] = {}
        for station, group in raw.items():
            if isinstance(group, bool) or not isinstance(group, int):
                raise SchemaError(f"groups[{station!r}] must be an integer")
            out[str(station)] = group
        return out
    if isinstance(raw, (list, tuple)):
        if len(raw) != len(stations):
            raise SchemaError("groups list must align with stations")
        out = {}
        for station, group in zip(stations, raw):
            if isinstance(group, bool) or not isinstance(group, int):
                raise SchemaError(f"groups[{station!r}] must be an integer")
            out[str(station)] = group
        return out
    raise SchemaError("groups must be a list or object")


@dataclass
class Log:
    """A parsed log: immutable records plus recoverable checkpoints."""

    stations: tuple[str, ...]
    generations: tuple[int, ...]
    ops: tuple[str, ...]
    groups: Mapping[str, int]
    records: tuple[Record, ...]
    checkpoints: tuple[Checkpoint, ...]

    def by_id(self) -> dict[str, Record]:
        return {record.id: record for record in self.records}

    def record(self, record_id: str) -> Optional[Record]:
        for record in self.records:
            if record.id == record_id:
                return record
        return None

    def checkpoint(self, checkpoint_id: str) -> Optional[Checkpoint]:
        for checkpoint in self.checkpoints:
            if checkpoint.id == checkpoint_id:
                return checkpoint
        return None

    def published_records(self) -> tuple[Record, ...]:
        return tuple(record for record in self.records if record.published)

    def unpublished_records(self) -> tuple[Record, ...]:
        return tuple(record for record in self.records if not record.published)

    def as_dict(self) -> dict[str, Any]:
        return {
            "stations": list(self.stations),
            "groups": dict(self.groups),
            "ops": list(self.ops),
            "generations": list(self.generations),
            "records": [record.as_dict() for record in self.records],
            "checkpoints": [checkpoint.as_dict() for checkpoint in self.checkpoints],
        }


def parse_log(data: Mapping[str, Any]) -> Log:
    """Validate and parse a raw log mapping.

    Raises :class:`SchemaError` on malformed input or secret-like content.
    """

    if not isinstance(data, Mapping):
        raise SchemaError("log must be a JSON object")
    _reject_secrets(data)

    stations_raw = data.get("stations", [])
    if not isinstance(stations_raw, (list, tuple)) or not all(
        isinstance(item, str) for item in stations_raw
    ):
        raise SchemaError("stations must be a list of strings")
    stations = tuple(stations_raw)

    generations_raw = data.get("generations", [])
    if not isinstance(generations_raw, (list, tuple)) or not all(
        isinstance(item, int) and not isinstance(item, bool)
        for item in generations_raw
    ):
        raise SchemaError("generations must be a list of integers")
    generations = tuple(generations_raw)

    ops_raw = data.get("ops", [])
    if not isinstance(ops_raw, (list, tuple)) or not all(
        isinstance(item, str) for item in ops_raw
    ):
        raise SchemaError("ops must be a list of strings")

    groups = _normalise_groups(data.get("groups"), stations)

    raw_records = data.get("records", [])
    if not isinstance(raw_records, (list, tuple)):
        raise SchemaError("records must be a list")
    records = tuple(
        parse_record(item, f"records[{index}]")
        for index, item in enumerate(raw_records)
    )

    seen_ids: set[str] = set()
    for record in records:
        if record.id in seen_ids:
            raise SchemaError(f"duplicate record id {record.id!r}")
        seen_ids.add(record.id)

    if stations:
        known = set(stations)
        for record in records:
            if record.station not in known:
                raise SchemaError(
                    f"record {record.id!r} references unknown station "
                    f"{record.station!r}"
                )

    raw_checkpoints = data.get("checkpoints", [])
    if not isinstance(raw_checkpoints, (list, tuple)):
        raise SchemaError("checkpoints must be a list")
    checkpoints = tuple(
        parse_checkpoint(item, f"checkpoints[{index}]")
        for index, item in enumerate(raw_checkpoints)
    )
    checkpoint_ids: set[str] = set()
    for checkpoint in checkpoints:
        if checkpoint.id in checkpoint_ids:
            raise SchemaError(f"duplicate checkpoint id {checkpoint.id!r}")
        checkpoint_ids.add(checkpoint.id)

    return Log(
        stations=stations,
        generations=generations,
        ops=tuple(ops_raw),
        groups=groups,
        records=records,
        checkpoints=checkpoints,
    )


def load_json(path: str | Path) -> Log:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return parse_log(raw)


def dump_json(log: Log, path: str | Path) -> None:
    Path(path).write_text(
        json.dumps(log.as_dict(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
