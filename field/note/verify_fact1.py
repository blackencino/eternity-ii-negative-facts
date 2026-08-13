#!/usr/bin/env python3
"""Standalone verifier for Negative Fact 1 about Eternity II.

Claim: in any complete legal Eternity II placement in which clue piece 181
occupies cell (x=2, y=13 from top) at rotation 1, piece 122 cannot occupy
cell (x=1, y=14) at rotation 1.

This script shares no code with the discovery pipeline. It needs only the
canonical tile table (256 rows: piece top right bottom left; color 0 = frame;
header "16 16 23"). Oriented edge convention: edge_at(d) = tile[(d + r) & 3],
d in (0=top, 1=right, 2=bottom, 3=left).

It verifies the three-cell argument: given the two placements above, cell
(2,14) admits exactly two placements (pieces 131 and 132, both rotation 3),
and no assignment of pairwise-distinct pieces legally fills the triple
(2,14),(1,15),(2,15). Since any completion must fill those cells, no
completion exists. The check ignores constraints outside the three-cell
region and uniqueness relative to pieces outside it, but it retains -- and
requires -- pairwise distinctness among the two assumed placements and the
three cells: in two of the six middle/left cases the edge requirements at
(2,15) are met, but only by the piece already occupying (1,15). The
impossibility holds a fortiori under the full rules.
"""
import sys

TOP, RIGHT, BOTTOM, LEFT = range(4)
W = H = 16

def main(tile_path: str) -> int:
    fields = open(tile_path).read().split()
    assert fields[:3] == ["16", "16", "23"], "unexpected tile header"
    tiles = {}
    cursor = 3
    for _ in range(256):
        piece, t, r, b, l = (int(v) for v in fields[cursor:cursor + 5])
        cursor += 5
        tiles[piece] = (t, r, b, l)

    def oriented(piece, rot):
        return tuple(tiles[piece][(d + rot) & 3] for d in range(4))

    def frame_ok(e, x, y):
        return ((e[TOP] == 0) == (y == 0) and (e[RIGHT] == 0) == (x == W - 1)
                and (e[BOTTOM] == 0) == (y == H - 1) and (e[LEFT] == 0) == (x == 0))

    hint_bottom = oriented(181, 1)[BOTTOM]   # color 13: forced top of (2,14)
    root_right = oriented(122, 1)[RIGHT]     # color 6:  forced left of (2,14)
    root_bottom = oriented(122, 1)[BOTTOM]   # color 19: forced top of (1,15)
    free = [p for p in tiles if p not in (181, 122)]

    middles = [(p, r) for p in free for r in range(4)
               if frame_ok(oriented(p, r), 2, 14)
               and oriented(p, r)[TOP] == hint_bottom
               and oriented(p, r)[LEFT] == root_right]
    completions = 0
    for pa, ra in middles:
        ea = oriented(pa, ra)
        for pb in free:
            if pb == pa:
                continue
            for rb in range(4):
                eb = oriented(pb, rb)
                if not frame_ok(eb, 1, 15) or eb[TOP] != root_bottom:
                    continue
                for pc in free:
                    if pc in (pa, pb):
                        continue
                    for rc in range(4):
                        ec = oriented(pc, rc)
                        if (frame_ok(ec, 2, 15) and ec[TOP] == ea[BOTTOM]
                                and ec[LEFT] == eb[RIGHT]):
                            completions += 1

    print(f"placements fitting cell (2,14): {middles}")
    print(f"legal fillings of (2,14),(1,15),(2,15): {completions}")
    ok = middles == [(131, 3), (132, 3)] and completions == 0
    print("FACT VERIFIED" if ok else "VERIFICATION FAILED")
    return 0 if ok else 1

if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "E2tiles.txt"))
