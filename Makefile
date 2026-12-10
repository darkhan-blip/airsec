# AIR-sec protocol — demo stand (TЗ stage 6).
# Thin wrapper over scripts/demo.py so the same flow works with or without make
# (on Windows without make, call `python scripts/demo.py <cmd>` directly).
#
#   make demo-up          # build + start the defense stack (postgres/redis/api/worker)
#   make demo-seed        # mint the demo API key
#   make attack S=3       # run scenario 3 (replay) + judge
#   make attack-all       # run all 7 scenarios + judge -> judge/report.html
#   make attack-all STAND=1   # drive the live target with real tools (needs `make demo-up-live`)
#   make demo-down        # stop and remove the stand

PY ?= python
S  ?= all
STAND_FLAG := $(if $(STAND),--stand,)

.PHONY: demo-up demo-up-live demo-seed attack attack-all demo-down

demo-up:
	$(PY) scripts/demo.py up

demo-up-live:
	$(PY) scripts/demo.py up --live

demo-seed:
	$(PY) scripts/demo.py seed

attack:
	$(PY) scripts/demo.py attack --scenario $(S) $(STAND_FLAG)

attack-all:
	$(PY) scripts/demo.py attack-all $(STAND_FLAG)

demo-down:
	$(PY) scripts/demo.py down
