.PHONY: install lint type test test-all up down crosscheck evalset recordings

install:
	uv sync

lint:
	uv run ruff check .
	uv run ruff format --check .

type:
	uv run mypy

# DB 없이 도는 테스트
test:
	uv run pytest -m "not integration"

# DB가 떠 있어야 하는 테스트까지 (make up 이후)
test-all:
	SIGMA_REPAIR_DATABASE_URL=postgresql://sigma_repair_app:dev-app@127.0.0.1:5432/sigma_repair \
	SIGMA_REPAIR_READONLY_DATABASE_URL=postgresql://sigma_repair_ro:dev-readonly@127.0.0.1:5432/sigma_repair \
	uv run pytest

up:
	docker compose up -d --build --wait

down:
	docker compose down -v

# 공식 검사 도구와의 대조를 다시 돌려 커밋된 보고서와 비교한다
crosscheck:
	uv run python -m sigma_repair_agent.data.fetch sigma evtx-sigma-checker baseline-win7-x86
	mkdir -p data/cache/extracted
	tar -xzf data/cache/baseline-win7-x86/win7-x86.tgz -C data/cache/extracted
	uv run python scripts/crosscheck.py --sigma data/cache/sigma \
		--checker data/cache/evtx-sigma-checker/evtx-sigma-checker \
		--baseline data/cache/extracted/win7-x86 \
		--out data/cache/crosscheck-result.json --check-against reports/crosscheck.json

# 평가셋을 다시 만들어 커밋된 목록, 누수 검사, 기준 결과, 문서의 표와 비교한다
evalset:
	uv run python -m sigma_repair_agent.data.fetch sigma argfuscator
	uv run python scripts/build_evalset.py
	uv run python scripts/check_evalset.py --files
	uv run python scripts/baseline.py --check
	uv run python scripts/render_baseline.py --check

# 사람이 쓴 룰을 공개 공격 녹화(3.4GB)에 다시 돌려 커밋된 보고서와 비교한다. CI에서는 돌리지 않는다
recordings:
	uv run python -m sigma_repair_agent.data.fetch sigma attack-data
	uv run python scripts/recordings.py --check
