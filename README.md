# 탐지룰 자동 개선 에이전트

`sigma-repair-agent` · 놓친 공격 로그를 받아 탐지룰(Sigma)을 고치고, 새 변형과 예전 공격, 정상 로그에 다시 돌려 검증한다.

"자동 개선"은 수정안을 만들고 검증하는 데까지다. 운영 장비에 룰을 적용하지 않는다.

> **현재 상태: 5단계 진행 중.** 룰 실행기, 변형 로그로 만든 고정된 평가셋, 사람이 쓴 룰의 기준 점수표, 비교 대상 두 가지(규칙으로 고치기, 자료를 찾아 LLM에 한 번 묻기)의 결과까지 있다([`docs/repair.md`](docs/repair.md)). LLM은 무료 GPU 노트북에서 돌리고 응답을 저장해 재생한다([`docs/kaggle.md`](docs/kaggle.md)). 실행 결과를 돌려주고 다시 고치게 하는 에이전트는 연습용 문항의 다섯 조건에서 돌린 결과까지 있다([`docs/agent.md`](docs/agent.md)). 시험용 문항은 아직 열지 않았다. 화면은 아직 없다. 계획은 [`docs/roadmap.md`](docs/roadmap.md)에 있다.

## 지금 되는 것

- **룰 실행기.** Sigma 룰과 로그(EVTX, Windows 이벤트 XML)를 넣으면 어느 이벤트가 걸렸는지 돌려준다. 실행하지 못한 룰이나 그 로그로 평가할 수 없는 룰은 "걸린 것 없음"과 구분해 보고한다. 설계와 검증은 [`docs/runner.md`](docs/runner.md).
- **공식 도구와의 대조.** SigmaHQ가 CI에서 쓰는 검사 도구와 같은 룰, 같은 로그로 결과를 비교했다. 결과는 [`reports/crosscheck.json`](reports/crosscheck.json)에 있고, CI가 매번 다시 돌려 같은지 확인한다.
- **변형 로그와 평가셋.** 녹화된 공격 로그의 값만 바꿔 "같은 공격을 조금 다르게 실행했다면 남았을 로그"를 만든다. 공격은 실행하지 않고, 바꿔도 같은 공격이 실행된다는 공개 근거가 있는 변형만 만든다([`docs/variants.md`](docs/variants.md)). 문항 284개를 공격 기법이 겹치지 않게 연습용과 시험용으로 나눠 해시로 고정했고, 정답이 새는 길을 스크립트로 검사한다. 알려 주지 않은 변형에 대한 결과는 변형 종류를 번갈아 숨겨서 잰다([`docs/evalset.md`](docs/evalset.md)).
- **사람이 쓴 룰의 기준 결과.** SigmaHQ 룰을 고치지 않고 변형 로그에 돌린 결과를 [`reports/`](reports/)에 두고, CI가 매번 다시 만들어 같은지 확인한다.
- **결과 기록.** 룰 판본, 로그 묶음, 실행 결과를 PostgreSQL에 중복 없이 남긴다.
- **외부 자료 검증.** 주소, 고정된 버전, sha256, 라이선스를 [`data/sources.yml`](data/sources.yml)에 두고, 받은 파일의 해시가 다르면 쓰지 않는다.

## 실행

```bash
make install   # 의존성 설치 (uv 필요)
```

```bash
make test      # DB 없이 도는 테스트
```

```bash
make up        # PostgreSQL과 앱을 컨테이너로 띄운다
```

```bash
make test-all  # DB가 필요한 테스트까지
```

### 룰을 로그에 돌려 보기

공개된 공격 녹화 로그 하나를 받아 이벤트 저장소로 만든다.

```bash
uv run python -m sigma_repair_agent.data.fetch sigma attack-t1003.001-atomic
```

```bash
uv run python -m sigma_repair_agent.cli ingest data/cache/attack-t1003.001-atomic --name t1003 --out data/cache/t1003.sqlite
```

SigmaHQ의 룰 하나를 그 로그에 돌린다.

```bash
uv run python -m sigma_repair_agent.cli run data/cache/sigma/rules/windows/process_access/proc_access_win_lsass_memdump.yml data/cache/t1003.sqlite
```

### 공식 도구와의 대조를 다시 돌리기

```bash
make crosscheck
```

### 평가셋을 다시 만들어 커밋된 값과 비교하기

```bash
make evalset
```

## 비슷한 프로젝트와 다른 점

LLM으로 탐지룰을 쓰고 고치는 공개 프로젝트는 이미 있다. 이 프로젝트가 다르게 하려는 것은 고친 룰이 정말 나아졌는지를 재는 방법이다. 아래는 각 프로젝트의 설명서를 읽고 정리한 것이고, 직접 실행해 보지는 않았다. 아래 표의 "이 프로젝트" 칸 가운데 수정과 비교는 3~5단계의 계획이다.

| | [DOC-foundry](https://github.com/mjha-arya/DOC-foundry) | [THE RULEPROOF PLATFORM](https://github.com/DKtech-dev/THE-RULEPROOF-PLATFORM) | 이 프로젝트 |
|---|---|---|---|
| 하는 일 | LLM이 룰을 쓰고, 코드가 판정하고, 실패하면 다시 쓴다 | 룰이 변형을 빠짐없이 잡는지 증명하고 최소 수정안을 계산한다 | 놓친 공격으로 룰을 고치고 다시 검증한다 |
| 공격 자료 | LLM이 만든 예시, 또는 공개 시험 명령 | 룰이 잡는 모든 명령줄(수식으로) | 공개된 공격 녹화와 그 변형 |
| 정상 자료 | LLM이 만든 예시 | 공개 정상 로그 | 공개 정상 로그(지금은 2묶음, 약 91만 건) |
| 고친 뒤의 확인 | 고칠 때 본 공격으로 | 증명 | 고칠 때 보여 주지 않은 변형으로 |
| 알려 주지 않은 변형 | 설명서에 없음 | 해당 없음(모델에 든 변형 전부를 다룸) | 변형 종류를 번갈아 숨겨서 잼 |

처음 이름은 `ruleproof`였다. 같은 분야에 같은 이름을 쓰는 위 프로젝트가 있어 바꿨다.

## 하지 않는 것

공격을 실행하지 않는다. 실제 시스템을 스캔하지 않는다. 만든 룰을 운영 장비에 자동으로 배포하지 않는다. 입력은 공개된 녹화 로그와 사용자가 올린 로그뿐이다.

## 외부 자료와 라이선스

자료는 저장소에 포함하지 않고 받아서 쓴다. 출처와 라이선스는 [`docs/data-sources.md`](docs/data-sources.md)에 있다.
