#!/usr/bin/env python3
"""Regenerate and check the nineteen DRAT traces supporting the paper."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent.parent
ENCODER = ROOT / "field/e2_candidate_cnf.py"
TILES = ROOT / "archive/sheerluck/tileInfo/E2tiles.txt"
FACT1_LEDGER = ROOT / "field/certificates/fact1-ledger.jsonl"
MANIFEST = ROOT / "field/certificates/manifest.json"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def canonicalize_cnf(source: Path, destination: Path) -> tuple[int, int]:
    """Remove DIMACS comments while validating the header and clause count."""
    variables = -1
    declared_clauses = -1
    observed_clauses = 0
    saw_header = False
    with source.open("rb") as input_stream, destination.open("wb") as output:
        for line_number, raw in enumerate(input_stream, start=1):
            stripped = raw.strip()
            if not stripped or stripped.startswith(b"c"):
                continue
            if stripped.startswith(b"p cnf "):
                if saw_header:
                    raise ValueError("CNF has more than one header")
                fields = stripped.split()
                if len(fields) != 4:
                    raise ValueError(f"malformed CNF header at line {line_number}")
                variables = int(fields[2])
                declared_clauses = int(fields[3])
                saw_header = True
                output.write(stripped + b"\n")
                continue
            if not saw_header:
                raise ValueError(f"clause precedes CNF header at line {line_number}")
            fields = stripped.split()
            if not fields or fields[-1] != b"0" or fields.count(b"0") != 1:
                raise ValueError(f"malformed clause at line {line_number}")
            for token in fields[:-1]:
                literal = int(token)
                if literal == 0 or abs(literal) > variables:
                    raise ValueError(f"out-of-range literal at line {line_number}")
            observed_clauses += 1
            output.write(stripped + b"\n")
    if not saw_header or observed_clauses != declared_clauses:
        raise ValueError(
            f"CNF clause count mismatch: declared {declared_clauses}, "
            f"observed {observed_clauses}"
        )
    return variables, observed_clauses


def checker_status(output: str) -> str:
    statuses = [
        line.strip()
        for line in output.replace("\r", "\n").splitlines()
        if line.strip() in {"s VERIFIED", "s NOT VERIFIED"}
    ]
    if statuses == ["s VERIFIED"]:
        return "VERIFIED"
    if statuses == ["s NOT VERIFIED"]:
        return "NOT_VERIFIED"
    return "MALFORMED"


def run_checker(
    checker: Path,
    cnf: Path,
    proof: Path,
    timeout_seconds: float,
) -> tuple[str, subprocess.CompletedProcess[str]]:
    process = subprocess.run(
        [str(checker), str(cnf), str(proof)],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout_seconds,
    )
    return checker_status(process.stdout), process


def require_checker_result(
    expected: str,
    checker: Path,
    cnf: Path,
    proof: Path,
    timeout_seconds: float,
    label: str,
) -> None:
    status, process = run_checker(checker, cnf, proof, timeout_seconds)
    expected_code = 0 if expected == "VERIFIED" else 1
    if status != expected or process.returncode != expected_code:
        tail = "\n".join(process.stdout.replace("\r", "\n").splitlines()[-20:])
        raise RuntimeError(
            f"{label}: expected {expected} with exit {expected_code}, got "
            f"{status} with exit {process.returncode}\n{tail}"
        )


def emit_formula(
    fact: dict[str, Any],
    encoding: str,
    temporary: Path,
) -> Path:
    fact_number = int(fact["fact"])
    stem = f"fact-{fact_number:02d}-{encoding}"
    raw_cnf = temporary / f"{stem}.raw.cnf"
    raw_manifest = temporary / f"{stem}.json"
    canonical_cnf = temporary / f"{stem}.cnf"
    command = [
        sys.executable,
        str(ENCODER),
        "--tiles",
        str(TILES),
        "--candidate-id",
        str(fact["candidate_id"]),
        "--adjacency-encoding",
        encoding,
        "--output",
        str(raw_cnf),
        "--manifest",
        str(raw_manifest),
    ]
    empty_ledger = temporary / "empty-ledger.jsonl"
    command.extend(
        ["--ledger", str(empty_ledger if fact_number == 1 else FACT1_LEDGER)]
    )
    process = subprocess.run(
        command,
        cwd=ROOT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    if process.returncode:
        raise RuntimeError(f"encoder failed for {stem}\n{process.stdout}")
    generated = json.loads(raw_manifest.read_text())
    expected_root = fact["placement"]
    observed_root = generated.get("root") or {}
    for key in ("piece_1based", "x", "y_from_top", "orientation"):
        if int(observed_root.get(key, -1)) != int(expected_root[key]):
            raise ValueError(f"{stem}: generated root does not match manifest")
    variables, clauses = canonicalize_cnf(raw_cnf, canonical_cnf)
    expected_formula = fact["formulas"][encoding]
    if (
        variables != int(expected_formula["variables"])
        or clauses != int(expected_formula["clauses"])
        or sha256_file(canonical_cnf) != expected_formula["cnf_sha256"]
    ):
        raise ValueError(f"{stem}: regenerated CNF identity mismatch")
    raw_cnf.unlink()
    raw_manifest.unlink()
    return canonical_cnf


def unpack_proof(
    record: dict[str, Any],
    temporary: Path,
    label: str,
) -> Path:
    source = ROOT / record["path"]
    if not source.is_file():
        raise FileNotFoundError(f"{label}: missing {source.relative_to(ROOT)}")
    destination = temporary / f"{label}.drat"
    with gzip.open(source, "rb") as input_stream, destination.open("wb") as output:
        shutil.copyfileobj(input_stream, output, length=1024 * 1024)
    if (
        destination.stat().st_size != int(record["bytes"])
        or sha256_file(destination) != record["sha256"]
    ):
        raise ValueError(f"{label}: proof identity mismatch")
    return destination


def verify(checker: Path, timeout_seconds: float) -> None:
    manifest = json.loads(MANIFEST.read_text())
    if manifest.get("schema") != "e2-public-certificates-v1":
        raise ValueError("unexpected certificate manifest schema")
    if sha256_file(TILES) != manifest["tiles_sha256"]:
        raise ValueError("tile table identity mismatch")
    facts = manifest["facts"]
    if [int(fact["fact"]) for fact in facts] != list(range(1, 19)):
        raise ValueError("manifest must contain Facts 1 through 18 in order")

    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="e2-certificates-") as directory:
        temporary = Path(directory)
        (temporary / "empty-ledger.jsonl").write_bytes(b"")
        empty_proof = temporary / "empty-proof.drat"
        empty_proof.write_bytes(b"")

        formulas: dict[tuple[int, str], Path] = {}
        proofs: dict[tuple[int, str], Path] = {}
        for fact in facts:
            fact_number = int(fact["fact"])
            for encoding, proof_record in fact["proofs"].items():
                formulas[(fact_number, encoding)] = emit_formula(
                    fact, encoding, temporary
                )
                proofs[(fact_number, encoding)] = unpack_proof(
                    proof_record, temporary, f"fact-{fact_number:02d}-{encoding}"
                )

        checks = 0
        for key, formula in formulas.items():
            fact_number, encoding = key
            require_checker_result(
                "VERIFIED",
                checker,
                formula,
                proofs[key],
                timeout_seconds,
                f"Fact {fact_number} {encoding} proof",
            )
            require_checker_result(
                "NOT_VERIFIED",
                checker,
                formula,
                empty_proof,
                timeout_seconds,
                f"Fact {fact_number} {encoding} empty-proof control",
            )
            if fact_number == 1:
                other_encoding = (
                    "direct-support" if encoding == "edge-color" else "edge-color"
                )
                cross_proof = proofs[(1, other_encoding)]
            else:
                other_fact = 2 + ((fact_number - 1) % 17)
                cross_proof = proofs[(other_fact, "edge-color")]
            require_checker_result(
                "NOT_VERIFIED",
                checker,
                formula,
                cross_proof,
                timeout_seconds,
                f"Fact {fact_number} {encoding} cross-proof control",
            )
            checks += 1

    elapsed = time.monotonic() - started
    print(
        "certificate_replay=pass "
        f"facts={len(facts)} traces={checks} "
        f"empty_controls={checks} cross_controls={checks} "
        f"seconds={elapsed:.1f}"
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--drat-trim",
        type=Path,
        required=True,
        help="path to the pinned DRAT-trim executable",
    )
    parser.add_argument("--timeout-seconds", type=float, default=600.0)
    options = parser.parse_args()
    checker = options.drat_trim.expanduser().resolve()
    if not checker.is_file() or not checker.stat().st_mode & 0o111:
        parser.error(f"DRAT-trim is not an executable file: {checker}")
    verify(checker, options.timeout_seconds)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
