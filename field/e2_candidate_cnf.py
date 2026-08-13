#!/usr/bin/env python3
"""Emit an independent CNF encoding for one strict-five E2 root."""

from __future__ import annotations

import argparse
import csv
import hashlib
import itertools
import json
import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


WIDTH = 16
HEIGHT = 16
PIECES = 256
FLAVORS = 23
TOP, RIGHT, BOTTOM, LEFT = range(4)
HINTS = (
    (181, 2, 13, 1),
    (255, 13, 2, 1),
    (249, 13, 13, 0),
    (208, 2, 2, 1),
    (139, 7, 8, 2),
)
REGIME = "strict-five-v1"
ZERO_SHA256 = "0" * 64
ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TILES = ROOT / "archive/sheerluck/tileInfo/E2tiles.txt"
DEFAULT_LEDGER = ROOT / "field/certificates/fact1-ledger.jsonl"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def atomic_json(path: Path, payload: dict[str, object]) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")
    os.replace(temporary, path)


def record_sha256(record: dict[str, object]) -> str:
    payload = dict(record)
    payload.pop("record_sha256", None)
    canonical = json.dumps(
        payload,
        ensure_ascii=True,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    return hashlib.sha256(canonical).hexdigest()


def load_ledger_snapshot(path: Path) -> dict[str, object]:
    """Load and fully verify an explicit frozen erasure ledger snapshot."""
    if not path.is_file():
        raise ValueError(f"ledger snapshot does not exist: {path}")
    ledger_sha256 = sha256_file(path)
    records: list[dict[str, object]] = []
    previous = ZERO_SHA256
    for line_number, line in enumerate(path.read_text().splitlines(), start=1):
        if not line.strip():
            continue
        raw = json.loads(line)
        if not isinstance(raw, dict):
            raise ValueError(f"ledger line {line_number} is not an object")
        record: dict[str, object] = raw
        sequence = len(records) + 1
        if record.get("entry") != sequence:
            raise ValueError(f"ledger line {line_number}: nonconsecutive entry")
        if record.get("regime") != REGIME:
            raise ValueError(f"ledger line {line_number}: wrong regime")
        if record.get("status") != "CERTIFIED_EMPTY":
            raise ValueError(
                f"ledger line {line_number}: entry is not certified empty"
            )
        if record.get("previous_record_sha256") != previous:
            raise ValueError(f"ledger line {line_number}: broken hash chain")
        observed = record_sha256(record)
        if record.get("record_sha256") != observed:
            raise ValueError(f"ledger line {line_number}: record hash mismatch")
        references = record.get("receipt_references")
        if not isinstance(references, list):
            raise ValueError(f"ledger line {line_number}: missing receipts")
        for reference in references:
            if not isinstance(reference, dict):
                raise ValueError(
                    f"ledger line {line_number}: malformed receipt reference"
                )
            receipt_path = ROOT / str(reference.get("path", ""))
            if not receipt_path.is_file():
                raise ValueError(
                    f"ledger line {line_number}: missing receipt {receipt_path}"
                )
            if sha256_file(receipt_path) != reference.get("sha256"):
                raise ValueError(
                    f"ledger line {line_number}: receipt hash mismatch "
                    f"for {receipt_path}"
                )
        records.append(record)
        previous = observed
    return {
        "path": str(path),
        "sha256": ledger_sha256,
        "head_record_sha256": previous,
        "records": records,
        "seqs": [int(record["entry"]) for record in records],
    }


def load_tiles(path: Path) -> list[tuple[int, int, int, int]]:
    fields = path.read_text().split()
    if len(fields) != 3 + PIECES * 5:
        raise ValueError(
            f"expected {3 + PIECES * 5} tile fields, got {len(fields)}"
        )
    values = [int(field) for field in fields]
    if tuple(values[:3]) != (WIDTH, HEIGHT, FLAVORS):
        raise ValueError(f"unexpected tile header: {values[:3]}")
    tiles: list[tuple[int, int, int, int]] = []
    cursor = 3
    for expected_piece in range(1, PIECES + 1):
        piece, *edges = values[cursor : cursor + 5]
        cursor += 5
        if piece != expected_piece:
            raise ValueError(
                f"piece {piece} appears where {expected_piece} was expected"
            )
        if any(edge < 0 or edge >= FLAVORS for edge in edges):
            raise ValueError(f"piece {piece} has an invalid edge")
        tiles.append(tuple(edges))
    return tiles


def oriented_edges(
    tile: tuple[int, int, int, int], orientation: int
) -> tuple[int, int, int, int]:
    return tuple(tile[(direction + orientation) & 3] for direction in range(4))


def boundary_valid(
    edges: tuple[int, int, int, int], x: int, y_from_top: int
) -> bool:
    return (
        (edges[TOP] == 0) == (y_from_top == 0)
        and (edges[RIGHT] == 0) == (x == WIDTH - 1)
        and (edges[BOTTOM] == 0) == (y_from_top == HEIGHT - 1)
        and (edges[LEFT] == 0) == (x == 0)
    )


@dataclass(frozen=True)
class Placement:
    variable: int
    cell: int
    x: int
    y_from_top: int
    piece: int
    orientation: int
    edges: tuple[int, int, int, int]


class VariablePool:
    def __init__(self) -> None:
        self.count = 0

    def new(self) -> int:
        self.count += 1
        return self.count


class ClauseWriter:
    def __init__(self, stream: object, variables: VariablePool) -> None:
        self.stream = stream
        self.variables = variables
        self.clauses = 0

    def add(self, literals: Iterable[int]) -> None:
        clause = tuple(literals)
        if not clause:
            self.stream.write("0\n")
        else:
            self.stream.write(" ".join(map(str, clause)) + " 0\n")
        self.clauses += 1

    def at_most_one(self, literals: list[int]) -> None:
        if len(literals) <= 1:
            return
        chain = [self.variables.new() for _ in range(len(literals) - 1)]
        self.add((-literals[0], chain[0]))
        for index in range(1, len(literals) - 1):
            self.add((-literals[index], chain[index]))
            self.add((-chain[index - 1], chain[index]))
            self.add((-literals[index], -chain[index - 1]))
        self.add((-literals[-1], -chain[-1]))

    def exactly_one(self, literals: list[int]) -> None:
        if not literals:
            self.add(())
            return
        self.add(literals)
        self.at_most_one(literals)


def fixed_placements() -> dict[int, tuple[int, int]]:
    fixed: dict[int, tuple[int, int]] = {}
    used_pieces: set[int] = set()
    for piece, x, y_from_top, orientation in HINTS:
        if not (0 <= x < WIDTH and 0 <= y_from_top < HEIGHT):
            raise ValueError("fixed placement coordinate is out of range")
        if not (1 <= piece <= PIECES and 0 <= orientation < 4):
            raise ValueError("fixed placement piece/orientation is out of range")
        cell = y_from_top * WIDTH + x
        if cell in fixed:
            raise ValueError(f"two fixed placements occupy cell {cell}")
        if piece in used_pieces:
            raise ValueError(f"piece {piece} is fixed twice")
        fixed[cell] = (piece, orientation)
        used_pieces.add(piece)
    return fixed


def build_placements(
    tiles: list[tuple[int, int, int, int]],
    variables: VariablePool,
) -> tuple[
    list[Placement],
    list[list[int]],
    list[list[int]],
    dict[int, Placement],
]:
    fixed = fixed_placements()
    fixed_pieces = {piece for piece, _orientation in fixed.values()}
    placements: list[Placement] = []
    by_cell: list[list[int]] = [[] for _ in range(WIDTH * HEIGHT)]
    by_piece: list[list[int]] = [[] for _ in range(PIECES + 1)]
    by_variable: dict[int, Placement] = {}
    for y_from_top in range(HEIGHT):
        for x in range(WIDTH):
            cell = y_from_top * WIDTH + x
            choices: Iterable[tuple[int, int]]
            if cell in fixed:
                choices = (fixed[cell],)
            else:
                choices = (
                    (piece, orientation)
                    for piece in range(1, PIECES + 1)
                    if piece not in fixed_pieces
                    for orientation in range(4)
                )
            for piece, orientation in choices:
                edges = oriented_edges(tiles[piece - 1], orientation)
                if not boundary_valid(edges, x, y_from_top):
                    if cell in fixed:
                        raise ValueError(
                            f"fixed placement {(piece, x, y_from_top, orientation)} "
                            "violates the frame"
                        )
                    continue
                variable = variables.new()
                placement = Placement(
                    variable,
                    cell,
                    x,
                    y_from_top,
                    piece,
                    orientation,
                    edges,
                )
                placements.append(placement)
                by_cell[cell].append(variable)
                by_piece[piece].append(variable)
                by_variable[variable] = placement
    if any(not choices for choices in by_cell):
        raise ValueError("a cell has no legal placement")
    if any(not by_piece[piece] for piece in range(1, PIECES + 1)):
        raise ValueError("a piece has no legal placement")
    return placements, by_cell, by_piece, by_variable


def placement_key(
    piece: int, x: int, y_from_top: int, orientation: int
) -> tuple[int, int, int, int]:
    return piece, x, y_from_top, orientation


def placement_index(
    placements: Iterable[Placement],
) -> dict[tuple[int, int, int, int], Placement]:
    return {
        placement_key(
            placement.piece,
            placement.x,
            placement.y_from_top,
            placement.orientation,
        ): placement
        for placement in placements
    }


def candidate_roots(
    tiles: list[tuple[int, int, int, int]],
) -> list[tuple[int, int, int, int]]:
    hint_cells = {
        y_from_top * WIDTH + x for _piece, x, y_from_top, _orientation in HINTS
    }
    hint_pieces = {piece for piece, _x, _y, _orientation in HINTS}
    interior_pieces = [
        piece
        for piece, tile in enumerate(tiles, start=1)
        if 0 not in tile and piece not in hint_pieces
    ]
    roots: list[tuple[int, int, int, int]] = []
    for y_from_bottom in range(1, HEIGHT - 1):
        y_from_top = HEIGHT - 1 - y_from_bottom
        for x in range(1, WIDTH - 1):
            if y_from_top * WIDTH + x in hint_cells:
                continue
            for piece in interior_pieces:
                for orientation in range(4):
                    roots.append((piece, x, y_from_top, orientation))
    return roots


def root_from_candidate_id(
    tiles: list[tuple[int, int, int, int]], candidate_id: int
) -> tuple[int, int, int, int]:
    roots = candidate_roots(tiles)
    if not 0 <= candidate_id < len(roots):
        raise ValueError(
            f"candidate id {candidate_id} is outside [0,{len(roots)})"
        )
    return roots[candidate_id]


def parse_placement_units(
    path: Path | None,
) -> list[tuple[int, int, int, int]]:
    if path is None:
        return []
    result: list[tuple[int, int, int, int]] = []
    with path.open() as stream:
        for line_number, raw_line in enumerate(stream, start=1):
            line = raw_line.partition("#")[0].strip()
            if not line:
                continue
            fields = line.replace(",", " ").split()
            if len(fields) != 4:
                raise ValueError(
                    f"{path}:{line_number}: expected piece x y_from_top "
                    "orientation"
                )
            result.append(tuple(map(int, fields)))
    return result


def emit_placement_map(path: Path, placements: list[Placement]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    with temporary.open("w", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(
            (
                "variable",
                "cell",
                "x",
                "y_from_top",
                "piece_1based",
                "orientation",
                "top",
                "right",
                "bottom",
                "left",
            )
        )
        for placement in placements:
            writer.writerow(
                (
                    placement.variable,
                    placement.cell,
                    placement.x,
                    placement.y_from_top,
                    placement.piece,
                    placement.orientation,
                    *placement.edges,
                )
            )
    os.replace(temporary, path)


def allocate_edge_variables(
    variables: VariablePool,
) -> dict[tuple[str, int, int], list[int]]:
    result: dict[tuple[str, int, int], list[int]] = {}
    for y in range(HEIGHT):
        for x in range(WIDTH - 1):
            result[("H", x, y)] = [
                variables.new() for _color in range(1, FLAVORS)
            ]
    for y in range(HEIGHT - 1):
        for x in range(WIDTH):
            result[("V", x, y)] = [
                variables.new() for _color in range(1, FLAVORS)
            ]
    return result


def edge_literal(
    edge_variables: dict[tuple[str, int, int], list[int]],
    key: tuple[str, int, int],
    color: int,
) -> int:
    if not 1 <= color < FLAVORS:
        raise ValueError(f"internal edge has frame color {color}")
    return edge_variables[key][color - 1]


def emit_edge_color_constraints(
    writer: ClauseWriter,
    placements: list[Placement],
    edge_variables: dict[tuple[str, int, int], list[int]],
) -> None:
    for literals in edge_variables.values():
        writer.exactly_one(literals)
    for placement in placements:
        x = placement.x
        y = placement.y_from_top
        if x > 0:
            writer.add(
                (
                    -placement.variable,
                    edge_literal(
                        edge_variables,
                        ("H", x - 1, y),
                        placement.edges[LEFT],
                    ),
                )
            )
        if x + 1 < WIDTH:
            writer.add(
                (
                    -placement.variable,
                    edge_literal(
                        edge_variables,
                        ("H", x, y),
                        placement.edges[RIGHT],
                    ),
                )
            )
        if y > 0:
            writer.add(
                (
                    -placement.variable,
                    edge_literal(
                        edge_variables,
                        ("V", x, y - 1),
                        placement.edges[TOP],
                    ),
                )
            )
        if y + 1 < HEIGHT:
            writer.add(
                (
                    -placement.variable,
                    edge_literal(
                        edge_variables,
                        ("V", x, y),
                        placement.edges[BOTTOM],
                    ),
                )
            )


def emit_direct_support_constraints(
    writer: ClauseWriter,
    placements: list[Placement],
) -> None:
    support: dict[tuple[int, int, int], list[int]] = {}
    for placement in placements:
        for direction, color in enumerate(placement.edges):
            support.setdefault(
                (placement.cell, direction, color), []
            ).append(placement.variable)
    neighbors = (
        (-WIDTH, TOP, BOTTOM),
        (1, RIGHT, LEFT),
        (WIDTH, BOTTOM, TOP),
        (-1, LEFT, RIGHT),
    )
    for placement in placements:
        for offset, direction, opposite in neighbors:
            if (
                (direction == TOP and placement.y_from_top == 0)
                or (direction == RIGHT and placement.x == WIDTH - 1)
                or (
                    direction == BOTTOM
                    and placement.y_from_top == HEIGHT - 1
                )
                or (direction == LEFT and placement.x == 0)
            ):
                continue
            matching = support.get(
                (
                    placement.cell + offset,
                    opposite,
                    placement.edges[direction],
                ),
                [],
            )
            writer.add((-placement.variable, *matching))


def emit_cnf(
    tiles_path: Path,
    ledger_path: Path,
    output_path: Path,
    manifest_path: Path,
    root: tuple[int, int, int, int] | None,
    adjacency_encoding: str = "edge-color",
    placement_units: list[tuple[int, int, int, int]] | None = None,
    placement_map_path: Path | None = None,
    candidate_id: int | None = None,
) -> dict[str, object]:
    tiles = load_tiles(tiles_path)
    ledger = load_ledger_snapshot(ledger_path)
    variables = VariablePool()
    placements, by_cell, by_piece, _by_variable = build_placements(tiles, variables)
    by_key = placement_index(placements)
    ledger_units: list[dict[str, int]] = []
    for raw_record in ledger["records"]:
        if not isinstance(raw_record, dict):
            raise AssertionError("verified ledger record lost its type")
        candidate = raw_record.get("candidate")
        if not isinstance(candidate, dict):
            raise ValueError(
                f"ledger entry {raw_record.get('entry')} has no candidate"
            )
        key = placement_key(
            int(candidate["piece_1based"]),
            int(candidate["x"]),
            int(candidate["y_from_top"]),
            int(candidate["orientation"]),
        )
        placement = by_key.get(key)
        if placement is None:
            raise ValueError(
                f"ledger entry {raw_record.get('entry')} placement is not "
                "in the stable strict-five base universe"
            )
        recorded_id = int(candidate["candidate_id"])
        roots = candidate_roots(tiles)
        if not 0 <= recorded_id < len(roots) or roots[recorded_id] != key:
            raise ValueError(
                f"ledger entry {raw_record.get('entry')} candidate id/tuple "
                "mismatch"
            )
        ledger_units.append(
            {
                "seq": int(raw_record["entry"]),
                "candidate_id": recorded_id,
                "variable": placement.variable,
            }
        )
    root_variable: int | None = None
    if root is not None:
        placement = by_key.get(root)
        if placement is None:
            raise ValueError(f"root placement is outside the base universe: {root}")
        root_variable = placement.variable
    resolved_placement_units: list[dict[str, int]] = []
    for key in placement_units or []:
        placement = by_key.get(key)
        if placement is None:
            raise ValueError(f"unit placement is outside the base universe: {key}")
        resolved_placement_units.append(
            {
                "piece_1based": key[0],
                "x": key[1],
                "y_from_top": key[2],
                "orientation": key[3],
                "variable": placement.variable,
            }
        )
    edge_variables = (
        allocate_edge_variables(variables)
        if adjacency_encoding == "edge-color"
        else {}
    )
    output_path.parent.mkdir(parents=True, exist_ok=True)
    body_path = output_path.with_suffix(output_path.suffix + ".body.tmp")
    final_path = output_path.with_suffix(output_path.suffix + ".tmp")
    with body_path.open("w") as body:
        writer = ClauseWriter(body, variables)
        body.write("c ledger_block_begin\n")
        for unit in ledger_units:
            body.write(
                f"c ledger_seq {unit['seq']} candidate_id "
                f"{unit['candidate_id']} blocking_variable "
                f"{unit['variable']}\n"
            )
            writer.add((-unit["variable"],))
        body.write("c ledger_block_end\n")
        if root_variable is not None:
            body.write(f"c conditioned_root_variable {root_variable}\n")
            writer.add((root_variable,))
        if resolved_placement_units:
            body.write("c control_placement_units_begin\n")
            for unit in resolved_placement_units:
                body.write(
                    f"c control_placement_unit piece={unit['piece_1based']} "
                    f"x={unit['x']} y_from_top={unit['y_from_top']} "
                    f"orientation={unit['orientation']} "
                    f"variable={unit['variable']}\n"
                )
                writer.add((unit["variable"],))
            body.write("c control_placement_units_end\n")
        for literals in by_cell:
            writer.exactly_one(literals)
        for piece in range(1, PIECES + 1):
            writer.exactly_one(by_piece[piece])
        if adjacency_encoding == "edge-color":
            emit_edge_color_constraints(
                writer, placements, edge_variables
            )
        elif adjacency_encoding == "direct-support":
            emit_direct_support_constraints(writer, placements)
        else:
            raise ValueError(
                f"unknown adjacency encoding {adjacency_encoding}"
            )
    root_comment = (
        "c root none\n"
        if root is None
        else (
            f"c root piece={root[0]} x={root[1]} "
            f"y_from_top={root[2]} orientation={root[3]}\n"
        )
    )
    comments = (
        "c schema e2-strict-five-root-cnf-v2\n"
        f"c tiles_sha256 {sha256_file(tiles_path)}\n"
        f"c ledger_snapshot_sha256 {ledger['sha256']}\n"
        f"c ledger_head_record_sha256 {ledger['head_record_sha256']}\n"
        "c ledger_seqs "
        + (",".join(map(str, ledger["seqs"])) or "none")
        + "\n"
        f"{root_comment}"
        "c placement semantics x(cell,piece,orientation)\n"
        + (
            "c adjacency semantics one shared nonzero color per internal "
            "edge\n"
            if adjacency_encoding == "edge-color"
            else "c adjacency semantics explicit matching-neighbor support\n"
        )
    )
    with final_path.open("w") as destination:
        destination.write(comments)
        destination.write(f"p cnf {variables.count} {writer.clauses}\n")
        with body_path.open() as body:
            shutil.copyfileobj(body, destination, length=1024 * 1024)
        destination.flush()
        os.fsync(destination.fileno())
    os.replace(final_path, output_path)
    body_path.unlink()
    placement_map: dict[str, object] | None = None
    if placement_map_path is not None:
        emit_placement_map(placement_map_path, placements)
        placement_map = {
            "path": str(placement_map_path),
            "sha256": sha256_file(placement_map_path),
            "rows": len(placements),
        }
    manifest: dict[str, object] = {
        "schema": "e2-strict-five-root-cnf-manifest-v2",
        "regime": REGIME,
        "tiles": str(tiles_path),
        "tiles_sha256": sha256_file(tiles_path),
        "ledger": {
            "path": str(ledger_path),
            "snapshot_sha256": ledger["sha256"],
            "head_record_sha256": ledger["head_record_sha256"],
            "seq_list": ledger["seqs"],
            "candidate_ids": [unit["candidate_id"] for unit in ledger_units],
            "blocking_variables": [unit["variable"] for unit in ledger_units],
        },
        "candidate_id": candidate_id,
        "root": (
            None
            if root is None
            else {
                "piece_1based": root[0],
                "x": root[1],
                "y_from_top": root[2],
                "orientation": root[3],
                "variable": root_variable,
            }
        ),
        "control_placement_units": resolved_placement_units,
        "official_hints": [
            {
                "piece_1based": piece,
                "x": x,
                "y_from_top": y,
                "orientation": orientation,
            }
            for piece, x, y, orientation in HINTS
        ],
        "placements": len(placements),
        "internal_edges": 2 * WIDTH * HEIGHT - WIDTH - HEIGHT,
        "adjacency_encoding": adjacency_encoding,
        "variables": variables.count,
        "clauses": writer.clauses,
        "cnf": str(output_path),
        "cnf_bytes": output_path.stat().st_size,
        "cnf_sha256": sha256_file(output_path),
        "placement_map": placement_map,
    }
    atomic_json(manifest_path, manifest)
    return manifest


def clauses_satisfied(
    clauses: list[tuple[int, ...]], assignment: dict[int, bool]
) -> bool:
    return all(
        any(
            assignment[abs(literal)] == (literal > 0)
            for literal in clause
        )
        for clause in clauses
    )


def self_test(tiles_path: Path, ledger_path: Path) -> None:
    for primary_count in range(1, 6):
        variables = VariablePool()
        primary = [variables.new() for _ in range(primary_count)]
        clauses: list[tuple[int, ...]] = []

        class Collector:
            def write(self, line: str) -> None:
                literals = tuple(map(int, line.split()[:-1]))
                clauses.append(literals)

        writer = ClauseWriter(Collector(), variables)
        writer.at_most_one(primary)
        auxiliary = list(range(primary_count + 1, variables.count + 1))
        for primary_values in itertools.product(
            (False, True), repeat=primary_count
        ):
            expected = sum(primary_values) <= 1
            observed = False
            for auxiliary_values in itertools.product(
                (False, True), repeat=len(auxiliary)
            ):
                assignment = dict(zip(primary, primary_values))
                assignment.update(zip(auxiliary, auxiliary_values))
                if clauses_satisfied(clauses, assignment):
                    observed = True
                    break
            if observed != expected:
                raise AssertionError(
                    f"sequential AMO failed for {primary_values}"
                )
    fixed = fixed_placements()
    if len(fixed) != 5:
        raise AssertionError("strict-five fixed placement handling failed")
    tiles = load_tiles(tiles_path)
    roots = candidate_roots(tiles)
    if len(roots) != 145924:
        raise AssertionError(f"root count is {len(roots)}, expected 145924")
    if roots[245] != (122, 1, 14, 1):
        raise AssertionError(f"candidate 245 mismatch: {roots[245]}")
    ledger = load_ledger_snapshot(ledger_path)
    if ledger["records"] and ledger["seqs"] != list(
        range(1, len(ledger["records"]) + 1)
    ):
        raise AssertionError("ledger sequence handling failed")
    print(
        f"self_test=pass roots={len(roots)} ledger_entries="
        f"{len(ledger['records'])}"
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--tiles",
        type=Path,
        default=DEFAULT_TILES,
    )
    parser.add_argument(
        "--ledger",
        type=Path,
        default=DEFAULT_LEDGER,
        help="certified placement exclusions to add as unit clauses",
    )
    parser.add_argument("--output", type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--placement-map", type=Path)
    parser.add_argument("--placement-units", type=Path)
    parser.add_argument("--candidate-id", type=int)
    parser.add_argument("--root-piece", type=int, default=122)
    parser.add_argument("--root-x", type=int, default=1)
    parser.add_argument("--root-y-from-top", type=int, default=14)
    parser.add_argument("--root-orientation", type=int, default=1)
    parser.add_argument(
        "--adjacency-encoding",
        choices=("edge-color", "direct-support"),
        default="edge-color",
    )
    parser.add_argument(
        "--without-root",
        action="store_true",
        help="encode only the five-hint base puzzle",
    )
    parser.add_argument("--self-test", action="store_true")
    options = parser.parse_args()
    if options.self_test:
        self_test(options.tiles, options.ledger)
        return 0
    if options.output is None or options.manifest is None:
        parser.error("--output and --manifest are required")
    if options.without_root and options.candidate_id is not None:
        parser.error("--without-root and --candidate-id are mutually exclusive")
    tiles = load_tiles(options.tiles)
    if options.without_root:
        root = None
        candidate_id = None
    elif options.candidate_id is not None:
        candidate_id = options.candidate_id
        root = root_from_candidate_id(tiles, candidate_id)
    else:
        root = (
            options.root_piece,
            options.root_x,
            options.root_y_from_top,
            options.root_orientation,
        )
        roots = candidate_roots(tiles)
        try:
            candidate_id = roots.index(root)
        except ValueError:
            candidate_id = None
    manifest = emit_cnf(
        options.tiles,
        options.ledger,
        options.output,
        options.manifest,
        root,
        options.adjacency_encoding,
        parse_placement_units(options.placement_units),
        options.placement_map,
        candidate_id,
    )
    print(json.dumps(manifest, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
