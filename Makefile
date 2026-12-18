.PHONY: install test lint demo clean

install:
	python -m pip install -e ".[dev]"

test:
	python -m pytest --cov=agentsl --cov-report=term-missing --cov-fail-under=75

lint:
	ruff check agentsl tests

demo:
	agentsl scan examples/vulnerable-agent --output-dir .demo-report --format html,json,md,sarif

clean:
	rm -rf .demo-report .pytest_cache .ruff_cache build dist *.egg-info
