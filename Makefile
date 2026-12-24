.DEFAULT_GOAL := help
.PHONY: help setup run status results test lint format typecheck ci clean

help: ## Show this list
	@awk 'BEGIN {FS = ":.*## "} /^[a-z-]+:.*## / {printf "  %-10s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

setup: ## Install the locked dependencies
	uv sync --locked

run: ## Fetch, transform, build and check health (writes data/, ignored by git)
	uv run threatfeeds run

status: ## Health of every source, from the fetch log
	uv run threatfeeds status

results: ## Profile the current snapshots, then redraw the figures and the README numbers
	uv run threatfeeds profile
	uv run threatfeeds figures
	uv run threatfeeds report

test: ## Run the tests with coverage
	uv run pytest --cov

lint: ## Lint and check the formatting
	uv run ruff check .
	uv run ruff format --check .

format: ## Fix what the linter can fix and reformat
	uv run ruff check --fix .
	uv run ruff format .

typecheck: ## Check the types
	uv run mypy

ci: lint typecheck test ## What the CI runs, except the Airflow job
	uv run threatfeeds report --check
	uv run threatfeeds figures --out "$$(mktemp -d)"

clean: ## Delete everything the pipeline wrote (the next run downloads it again)
	find data -mindepth 1 -maxdepth 1 ! -name samples -exec rm -rf {} +
