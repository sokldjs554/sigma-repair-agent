.PHONY: install lint type test test-all up down crosscheck evalset recordings benign-stores runs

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

# 정상 로그 두 묶음을 받아 이벤트 저장소로 만든다(이미 있으면 건너뛴다)
benign-stores:
	uv run python -m sigma_repair_agent.data.fetch baseline-win7-x86 baseline-win10-client
	mkdir -p data/cache/extracted data/cache/stores
	test -f data/cache/stores/win7.sqlite || (tar -xzf data/cache/baseline-win7-x86/win7-x86.tgz -C data/cache/extracted && \
		uv run python -m sigma_repair_agent.cli ingest data/cache/extracted/win7-x86 --name win7 --out data/cache/stores/win7.sqlite)
	test -f data/cache/stores/win10.sqlite || (tar -xzf data/cache/baseline-win10-client/win10-client.tgz -C data/cache/extracted && \
		uv run python -m sigma_repair_agent.cli ingest data/cache/extracted/Logs_Client --name Logs_Client --out data/cache/stores/win10.sqlite)

RUN_METHOD = uv run python scripts/run_method.py --split dev --check \
	--benign win7=data/cache/stores/win7.sqlite win10=data/cache/stores/win10.sqlite \
	--recordings data/cache/recordings/process.sqlite

# 수정 방식을 연습용 문항에 다시 돌려 커밋된 결과와 비교한다. 시험용은 여기서 돌리지 않는다
runs: benign-stores evalset recordings
	$(RUN_METHOD) --method rule_based
	$(RUN_METHOD) --method rule_based --withhold rename
	$(RUN_METHOD) --method rule_based --withhold relocate
	$(RUN_METHOD) --method rule_based --withhold option_char
	$(RUN_METHOD) --method rule_based --withhold quote_insert
	uv run python scripts/replay_stored.py
	uv run python scripts/check_copied_values.py --check
	uv run python scripts/render_runs.py --check
