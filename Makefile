.PHONY: install test lint demo clean

install:
	python -m pip install -e .[dev]

test:
	pytest -q

lint:
	ruff check src tests
	ruff format --check src tests

demo:
	PYTHONPATH=src python -m bgpsentinel.cli run \
		--policy examples/watch.yml \
		--stream tests/fixtures/ris_stream.jsonl \
		--vrps tests/fixtures/vrps.json \
		--store store

clean:
	rm -rf store *.egg-info .pytest_cache .ruff_cache
	find . -name __pycache__ -type d -exec rm -rf {} +
