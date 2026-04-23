.PHONY: install test run bench clean

install:
	pip install -r requirements.txt

test:
	pytest -v

run:
	python main.py

bench:
	python benchmark.py

clean:
	python -c "import shutil, pathlib; [shutil.rmtree(p, ignore_errors=True) for p in pathlib.Path('.').rglob('__pycache__')]"