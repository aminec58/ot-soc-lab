.PHONY: aide test lint preuves

aide:
	@echo "make test     tests Python, puis tests de l'automate si STruC++ est installe"
	@echo "make lint     analyse statique du Python (ruff)"
	@echo "make preuves  verifie que chaque commit de la branche a sa preuve"

test:
	python3 -m unittest discover -s tests
	@if command -v strucpp >/dev/null; then \
		strucpp plc/station_pompage.st --test plc/tests/test_station_pompage.st; \
	else \
		echo "STruC++ absent : tests de l'automate non lances"; \
	fi

lint:
	ruff check .

preuves:
	python3 scripts/check_preuves.py origin/main..HEAD
