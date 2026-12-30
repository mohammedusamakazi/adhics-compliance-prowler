# One command per step. Run `make help` to list them.
PYTHON ?= python3

.PHONY: help install build check test wheel diagrams clean

help: ## List the targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-8s %s\n", $$1, $$2}'

install: ## Install the pinned build and test tools
	$(PYTHON) -m pip install -r requirements-dev.txt

build: ## Validate the mappings and regenerate the Prowler JSON and coverage report
	$(PYTHON) scripts/build.py

check: ## Fail if the committed generated files are out of date
	$(PYTHON) scripts/build.py --check

test: ## Run the unit tests
	$(PYTHON) -m pytest -q

wheel: ## Build the installable package into dist/
	$(PYTHON) -m build --wheel --outdir dist/

diagrams: ## Regenerate the README hero image from the generated pack
	$(PYTHON) docs/diagrams/generate.py docs/diagrams

clean: ## Remove build output
	rm -rf build dist/*.whl dist/*.tar.gz src/*.egg-info .pytest_cache
