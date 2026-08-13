# Eighteen Certified Impossible Placements in Eternity II

This repository is the self-contained release accompanying the technical note
*Eighteen Certified Impossible Placements in Eternity II with the Five Official
Clues Fixed*.

The release is intentionally small. It contains:

- the paper source in `field/note/e2-negative-fact-1.tex`;
- the 256-piece numerical tile table in
  `archive/sheerluck/tileInfo/E2tiles.txt`;
- the CNF encoder in `field/e2_candidate_cnf.py`;
- a standalone check of the hand proof in `field/note/verify_fact1.py`;
- nineteen compressed DRAT traces: two encodings for Fact 1 and one for each
  of Facts 2--18; and
- `field/verify_certificates.py`, which regenerates every checked CNF and
  replays the proof and rejection controls.

The CNFs are deliberately not stored. The verifier regenerates them from the
published tile table and encoder, removes non-semantic DIMACS comments, checks
their recorded digests, and then invokes DRAT-trim. Facts 2--18 are regenerated
with the already certified exclusion of Fact 1, exactly as described in the
paper.

## Verification

The verification requires Python 3 and DRAT-trim at commit
`2e3b2dc0ecf938addbd779d42877b6ed69d9a985`. CaDiCaL is not required for
checking; the traces were produced by CaDiCaL 3.0.1 at commit
`c60730422e758ef1cebe7aeddf2dda31c996bf04`.

Run the hand check:

```sh
python3 field/note/verify_fact1.py \
  archive/sheerluck/tileInfo/E2tiles.txt
```

Replay all nineteen machine traces and their empty-proof and cross-proof
controls:

```sh
python3 field/verify_certificates.py \
  --drat-trim /path/to/drat-trim
```

The full replay uses less than 1 GB of temporary CNF and proof data and
normally takes a few minutes. Temporary files are removed when it finishes.

## Paper

With Tectonic installed:

```sh
make paper
```

The resulting PDF is written beside the TeX source and is ignored by Git.

## Release boundary

Exploratory run logs, hardware telemetry, local machine metadata, workflow
records, commercial puzzle scans, and legacy source snapshots are not part of
this release. They are not needed to state or check the eighteen claims.

Eternity II is the property of its respective rights holders. The numerical
table here is included only to identify the instance checked by the paper and
certificates.
