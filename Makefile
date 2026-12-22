.PHONY: install check range integration benchmark dashboard leaderboard
install:
	uv sync --locked --python 3.12
check:
	uv run ruff check offscript tests scripts
	uv run ruff format --check offscript tests scripts
	uv run mypy offscript
	uv run pytest -m 'not docker'
	uv run offscript scenarios validate
	uv run python -m offscript.public
range:
	docker compose build range
integration: range
	OFFSCRIPT_DOCKER=1 uv run pytest -m docker
benchmark:
	uv run offscript compare --mode simulation --trials 3
dashboard:
	npm --prefix dashboard ci
	npm --prefix dashboard test
	npm --prefix dashboard run build
	uv run offscript dashboard
leaderboard:
	uv run python -m offscript.public
