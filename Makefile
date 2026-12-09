SHELL := /usr/bin/env bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help
.DELETE_ON_ERROR:
MAKEFLAGS += --no-builtin-rules
MAKEFLAGS += --warn-undefined-variables

UV ?= uv
export UV_FROZEN ?= 1
PYTEST ?= $(UV) run pytest
PYTEST_COV_ARGS ?= --cov=src --cov-report=term-missing:skip-covered --cov-report=xml --cov-report=html --junitxml=junit.xml
PYTHON_VERSIONS = $(or $(shell $(UV) run --no-sync python scripts/python_versions.py --shell),$(error unable to read Python version policy))
ISOLATED_UV = VIRTUAL_ENV= UV_LINK_MODE=copy UV_PROJECT_ENVIRONMENT="$$env_dir" $(UV)

.PHONY: setup format fix lint pyrefly check-all pre-commit
.PHONY: security security-full audit trivy zizmor
.PHONY: test test-cov test-cov-lowest-direct test-e2e test-live
.PHONY: docs docs-serve docs-format
.PHONY: build build-smoke ci ci-checks ci-lower-bounds clean help

# Public targets are intended for day-to-day contributor workflows.
# Advanced targets are occasional utility tasks.
# Internal targets are mostly CI plumbing and low-level building blocks.

# --- Public targets ---

setup: ## Public: Bootstrap local development tooling (dependencies, Python versions, prek hooks).
	$(UV) sync --all-groups
	$(UV) python install $(PYTHON_VERSIONS)
	$(UV) run prek install

format: ## Public: Format code with Ruff.
	$(UV) run ruff format

fix: ## Public: Apply Ruff autofixes and format code.
	$(UV) run ruff check --fix
	$(UV) run ruff format

lint: ## Public: Run linting, static checks, docs formatting checks, and complexity checks.
	$(UV) run ruff format --check
	$(UV) run ruff check
	$(UV) run --group=docs mdformat --check docs README.md
	$(UV) run --group=docs zensical build --strict
	$(MAKE) pyrefly

pyrefly: ## Internal: Run strict source and basic test type checks.
	$(UV) run pyrefly check src --preset strict
	$(UV) run pyrefly check tests --preset basic

test: ## Public: Run test suite (excluding live tests).
	$(PYTEST) -m "not live"

security: audit zizmor ## Public: Run core security scans.

docs: ## Public: Build documentation.
	rm -rf site
	$(UV) run --group=docs zensical build --strict

ci-checks: lint security ## Internal: Run shared CI lint and security checks.

ci: ci-checks test-cov ## Public: Run CI-equivalent checks locally.

clean: ## Public: Remove caches, artifacts, and generated reports.
	find . -type d -name "__pycache__" -exec rm -rf {} +
	find . -name "*.py[co]" -delete
	rm -rf .pytest_cache/ .ruff_cache/ .cache/ .coverage .hypothesis
	rm -rf coverage.xml junit.xml htmlcov/ dist/ build/
	rm -rf *.sarif site/

help: ## Public: Show available public and advanced targets.
	@awk 'BEGIN {printf "\nPublic targets:\n\n"} /^[a-zA-Z0-9_.-]+:.*## Public:/ {split($$0, parts, ":.*## Public: "); printf "  %-18s %s\n", parts[1], parts[2]} END {print ""}' $(MAKEFILE_LIST)
	@awk 'BEGIN {printf "Advanced targets:\n\n"} /^[a-zA-Z0-9_.-]+:.*## Advanced:/ {split($$0, parts, ":.*## Advanced: "); printf "  %-18s %s\n", parts[1], parts[2]} END {print ""}' $(MAKEFILE_LIST)

# --- Advanced targets ---

check-all: ## Advanced: Run lint + tests across supported Python versions in isolated temp envs.
	@tmp_root="$$(mktemp -d)"; \
	trap 'rm -rf "$$tmp_root"' EXIT INT TERM; \
	for version in $(PYTHON_VERSIONS); do \
		echo "=== Python $$version ==="; \
		env_dir="$$tmp_root/py$$version"; \
		$(ISOLATED_UV) sync --python "$$version" --group lint --group test --frozen; \
		$(ISOLATED_UV) run --python "$$version" --no-sync --group lint ruff format --check; \
		$(ISOLATED_UV) run --python "$$version" --no-sync --group lint ruff check; \
		$(ISOLATED_UV) run --python "$$version" --no-sync --group lint pyrefly check src --preset strict; \
		$(ISOLATED_UV) run --python "$$version" --no-sync --group lint pyrefly check tests --preset basic; \
		$(ISOLATED_UV) run --python "$$version" --no-sync --group test pytest -q -m "not live"; \
	done

pre-commit: ## Public: Run all prek hooks.
	$(UV) run prek run --all-files

security-full: security trivy ## Advanced: Run all security scans, including Trivy.

docs-serve: ## Advanced: Serve docs locally on port 8000.
	@echo "Serving documentation at http://localhost:8000 (Ctrl+C to stop)"
	$(UV) run --group=docs zensical serve --dev-addr 127.0.0.1:8000

docs-format: ## Advanced: Format Markdown docs files.
	$(UV) run --group=docs mdformat docs README.md

build: ## Advanced: Build source and wheel distributions.
	$(UV) build

build-smoke: ## Advanced: Build distributions and verify the wheel can be imported in isolation.
	rm -rf .venv-build-smoke
	rm -rf dist build
	$(UV) build
	$(UV) run --group=build twine check dist/*
	$(UV) venv .venv-build-smoke
	$(UV) pip install --python .venv-build-smoke/bin/python dist/*.whl
	.venv-build-smoke/bin/python -c "from cb_events import Event, EventType; event = Event.model_validate({'method': 'tip', 'id': 'smoke', 'object': {'tip': {'tokens': 1}}}); assert event.type is EventType.TIP and event.tip is not None and event.tip.tokens == 1"
	$(UV) venv .venv-sdist-smoke
	$(UV) pip install --python .venv-sdist-smoke/bin/python dist/*.tar.gz
	.venv-sdist-smoke/bin/python -c "from cb_events import EventType; assert EventType.TIP.value == 'tip'"
	rm -rf .venv-build-smoke
	rm -rf .venv-sdist-smoke

ci-lower-bounds: ci-checks test-cov-lowest-direct ## Advanced: Run CI checks with lowest direct dependency bounds.

# --- Internal targets ---

zizmor: ## Internal: Run Zizmor and emit SARIF.
	$(UV) run --group=security zizmor --format=sarif . > zizmor.sarif

audit: ## Internal: Audit dependencies against known vulnerabilities.
	$(UV) audit --preview-features audit-command

trivy: ## Internal: Run Trivy vulnerability and config scans.
	@command -v trivy >/dev/null 2>&1 || { \
		echo "Trivy not found. Install: https://trivy.dev/docs/latest/getting-started/installation/"; \
		exit 1; \
	}
	trivy fs --severity HIGH,CRITICAL --include-dev-deps --scanners vuln --format table .
	trivy config --severity HIGH,CRITICAL --format table .

test-cov: ## Internal: Run tests with coverage and JUnit output (excluding live tests).
	$(PYTEST) -m "not live" $(PYTEST_COV_ARGS)

test-cov-lowest-direct: ## Internal: Run tests in an isolated environment at the lowest direct dependency bounds.
	UV_FROZEN=0 $(UV) run --isolated --resolution lowest-direct --no-default-groups --group=test pytest -m "not live" $(PYTEST_COV_ARGS)

test-e2e: ## Internal: Run mocked end-to-end tests.
	$(PYTEST) -m "e2e and not live"

test-live: ## Internal: Run live end-to-end tests (requires CB_RUN_LIVE_TESTS=1 and CB_EVENTS_URL).
	$(PYTEST) -m "live and e2e"
