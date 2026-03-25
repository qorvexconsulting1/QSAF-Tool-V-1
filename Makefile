# Copyright 2025 Qorvex Consulting
.PHONY: install lint format test test-unit test-integration test-cov clean serve dist

install:
	pip install -e ".[dev]"
	pre-commit install

lint:
	ruff check qsaf/ tests/
	mypy qsaf/

format:
	ruff format qsaf/ tests/
	ruff check --fix qsaf/ tests/

test:
	pytest tests/

test-unit:
	pytest tests/unit/ -m "not slow and not llm and not integration"

test-integration:
	pytest tests/integration/ -m integration

test-cov:
	pytest tests/ --cov=qsaf --cov-report=term-missing --cov-report=html

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache htmlcov dist build *.egg-info
	find . -type d -name __pycache__ -exec rm -rf {} +

serve:
	uvicorn qsaf.api.api_server:app --reload --host 0.0.0.0 --port 8000

dist: clean
	pip install hatch --quiet
	hatch build
	@echo "Distribution artifacts in dist/"
