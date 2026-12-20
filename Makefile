.PHONY: install test eval demo assets clean
install:   ## install in editable mode (no dependencies needed)
	pip install -e .
test:      ## run the unit and end-to-end tests
	PYTHONPATH=src python -m unittest discover -s tests -v
eval:      ## run the benchmark and ablation
	PYTHONPATH=src python -m mcpguard eval
demo:      ## run the end-to-end attack demo (no network, no API key)
	PYTHONPATH=src python examples/run_demo.py
assets:    ## regenerate docs/assets/*.png from real results (needs matplotlib)
	python scripts/make_assets.py
clean:
	find . -name __pycache__ -prune -exec rm -rf {} +
	rm -f mcpguard-audit.jsonl mcpguard-pins.json mcpguard-report.html
