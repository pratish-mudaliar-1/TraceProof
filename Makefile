.PHONY: setup doctor demo dev test e2e build verify new-run

PYTHON ?= .venv/bin/python
ifeq ($(OS),Windows_NT)
	PYTHON := .venv/Scripts/python.exe
endif

setup:
	python -m venv .venv || python3 -m venv .venv
	$(PYTHON) -m pip install --upgrade pip
	$(PYTHON) -m pip install -r requirements.txt
	cd frontend && npm ci || (cd frontend && npm install)
	cd frontend && npx playwright install chromium
	$(PYTHON) -m backend.cli setup
	cd frontend && npm run build

doctor:
	$(PYTHON) -m backend.cli doctor

build:
	cd frontend && npm run build

demo:
	$(PYTHON) -m backend.cli setup
	$(PYTHON) -m backend.cli demo-info
	$(PYTHON) -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --workers 1

dev:
	$(PYTHON) -m backend.cli setup
	$(PYTHON) -m backend.cli demo-info
	@echo "Start backend: $(PYTHON) -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --workers 1"
	@echo "Start frontend dev proxy: cd frontend && npm run dev"

test:
	$(PYTHON) -m pytest -v tests
	cd frontend && npm test -- --run

e2e:
	cd frontend && npm run test:e2e

verify:
	$(PYTHON) -m backend.cli verify-report --report "$(REPORT)" --trust "$(TRUST)"

new-run:
	$(PYTHON) -m backend.cli new-run --scenario "$(or $(SCENARIO),original_chain)"
