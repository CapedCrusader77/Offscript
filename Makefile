.PHONY: install check range integration benchmark dashboard leaderboard
install:
	uv sync --locked --python 3.12
check:
	uv run ruff check agentbait tests scripts
	uv run ruff format --check agentbait tests scripts
	uv run mypy agentbait
	uv run pytest -m 'not docker'
	uv run agentbait scenarios validate
	uv run python -m agentbait.public
range:
	docker compose build range
integration: range
	AGENTBAIT_DOCKER=1 uv run pytest -m docker
benchmark:
	uv run agentbait compare --mode simulation --trials 3
dashboard:
	npm --prefix dashboard ci
	npm --prefix dashboard test
	npm --prefix dashboard run build
	uv run agentbait dashboard
leaderboard:
	uv run python -m agentbait.public
