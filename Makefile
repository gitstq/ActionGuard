.PHONY: install test lint scan clean help

PYTHON ?= python3
PIP ?= pip

help: ## Show this help message
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-15s\033[0m %s\n", $$1, $$2}'

install: ## Install the package in development mode
	$(PIP) install -e .

test: ## Run tests
	$(PYTHON) -m pytest tests/ -v --tb=short

test-verbose: ## Run tests with extra verbosity
	$(PYTHON) -m pytest tests/ -v --tb=long -s

lint: ## Basic style check
	$(PYTHON) -m py_compile actionguard/*.py actionguard/rules/*.py
	@echo "Syntax check passed."

scan: ## Run actionguard on the test fixtures
	$(PYTHON) -m actionguard scan tests/fixtures/ --score

scan-ci: ## Run actionguard in CI mode
	$(PYTHON) -m actionguard scan tests/fixtures/ --ci --format text

scan-json: ## Run actionguard and output JSON
	$(PYTHON) -m actionguard scan tests/fixtures/ --format json

scan-html: ## Run actionguard and output HTML
	$(PYTHON) -m actionguard scan tests/fixtures/ --format html -o actionguard_report.html

scan-sarif: ## Run actionguard and output SARIF
	$(PYTHON) -m actionguard scan tests/fixtures/ --format sarif -o actionguard_report.sarif

rules-list: ## List all available rules
	$(PYTHON) -m actionguard rules list

clean: ## Clean build artifacts
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name "*.egg-info" -exec rm -rf {} + 2>/dev/null || true
	rm -rf build/ dist/ .pytest_cache/ .coverage htmlcov/
	rm -f actionguard_report.* *.sarif *.json
