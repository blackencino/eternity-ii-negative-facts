PYTHON ?= python3
DRAT_TRIM ?= drat-trim
TECTONIC ?= tectonic
PAPER := field/note/e2-negative-fact-1.tex

.PHONY: paper fact1 verify clean

paper:
	$(TECTONIC) $(PAPER)

fact1:
	$(PYTHON) field/note/verify_fact1.py \
		archive/sheerluck/tileInfo/E2tiles.txt

verify: fact1
	$(PYTHON) field/verify_certificates.py --drat-trim $(DRAT_TRIM)

clean:
	$(RM) field/note/e2-negative-fact-1.pdf
