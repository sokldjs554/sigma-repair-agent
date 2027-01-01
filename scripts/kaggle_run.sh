#!/usr/bin/env bash
# GPU가 있는 무료 노트북(Kaggle, Colab)에서 LLM을 쓰는 방식을 돌리고, 모델의 응답을 묶어 낸다.
#
#   bash scripts/kaggle_run.sh
#
# 하는 일: 의존성 설치 → 평가 자료 준비 → 모델 서버 설치와 실행 → 모델마다 (받기 → 실행 → 지우기)
# → 응답 파일을 zip으로 묶기. 조건 하나가 끝날 때마다 zip을 다시 묶으므로, 중간에 멈춰도
# 그때까지의 결과는 받을 수 있다. 결과 폴더가 남아 있으면 다시 돌릴 때 끝난 조건은 건너뛰고,
# 하다 만 조건은 이미 받은 응답을 다시 묻지 않고 이어서 한다.
#
# 바꿀 수 있는 값(환경 변수):
#   METHODS     돌릴 방식들                      (기본: "plain_rag". 에이전트는 "agent retry_blind",
#               한 가지만 끈 것은 "agent_nosearch agent_nohistory")
#   MODELS      돌릴 모델들                      (기본: "qwen3-14b phi-4")
#   CONDITIONS  숨길 변형 종류들. "-"는 숨기지 않음 (기본: "- rename relocate option_char quote_insert")
#   OUT         결과 zip을 둘 폴더                (기본: /kaggle/working, 없으면 현재 폴더)
#               Colab에서는 구글 드라이브의 폴더를 준다. 세션이 끊겨도 남는 곳이어야 이어서 돈다.
#   STATE       이어서 하는 데 쓰는 것을 둘 폴더   (기본: $OUT/sigma-repair-state)
#   ALLOW_CPU   1이면 GPU가 없어도 돈다(동작 확인용)
#   FIRST       앞의 N문항만 돈다(동작 확인용 모델에서만 된다)
#   FINAL       시험용을 돌린다. 1, 2, 3 가운데 몇 번째 묶음인지 준다(docs/final-plan.md).
#               방식, 모델, 조건은 묶음마다 정해져 있어 바꿀 수 없다
#   HOURS       이 시간이 지나면 새로 묻지 않고 그때까지의 것을 묶고 끝낸다 (기본: 10)
#               무료 노트북은 세션 시간에 한도가 있고, 끊기면 결과가 남지 않을 수 있다
set -euo pipefail

METHODS=${METHODS:-"plain_rag"}
MODELS=${MODELS:-"qwen3-14b phi-4"}
CONDITIONS=${CONDITIONS:-"- rename relocate option_char quote_insert"}
FINAL=${FINAL:-}
SPLIT=dev
final=()
ZIP_NAME=sigma-repair-kaggle-output.zip
if [ -n "$FINAL" ]; then
  MODELS=qwen3-14b METHODS="plain_rag agent"
  case "$FINAL" in
    1) CONDITIONS="-"; METHODS="$METHODS retry_blind" ;;
    2) CONDITIONS="rename relocate" ;;
    3) CONDITIONS="option_char quote_insert" ;;
    *) echo "FINAL은 1, 2, 3 가운데 하나다"; exit 1 ;;
  esac
  SPLIT=eval final=(--final) ZIP_NAME=sigma-repair-final-$FINAL.zip
fi
HOURS=${HOURS:-10}
DEADLINE=$((SECONDS + HOURS * 3600))
OUT=${OUT:-$([ -d /kaggle/working ] && echo /kaggle/working || pwd)}
ALLOW_CPU=${ALLOW_CPU:-0}
PORT=${PORT:-11434}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
CACHE=$ROOT/data/cache
OLLAMA_DIR=${OLLAMA_DIR:-$CACHE/ollama}
OLLAMA=$OLLAMA_DIR/bin/ollama
export OLLAMA_HOST=127.0.0.1:$PORT OLLAMA_MODELS=$CACHE/ollama-models
export OLLAMA_CONTEXT_LENGTH=16384 OLLAMA_NUM_PARALLEL=1 OLLAMA_KEEP_ALIVE=24h
STORES="win7=$CACHE/stores/win7.sqlite win10=$CACHE/stores/win10.sqlite"

# 노트북 이미지의 파이썬을 쓰지 않고 uv가 따로 받는 파이썬을 쓴다. Kaggle 이미지는 파이썬이
# 뜰 때마다 자기 설정 파일을 읽는데, 그 파일이 우리 환경에 없는 모듈(wrapt)을 찾아서
# 명령마다 "No module named 'wrapt'"라는 줄이 찍힌다. 따로 받은 파이썬은 그 파일을 읽지 않는다.
export UV_PYTHON_PREFERENCE=only-managed UV_PYTHON=3.13

# 실행 정보 파일의 이름에 붙인다. 여러 번 나눠 돌려도 앞선 실행의 정보를 덮어쓰지 않는다.
RUN_ID=$(date -u +%Y%m%dT%H%M%SZ)

step() { echo; echo "=== $* ($(date -u +%H:%M:%S) UTC)"; }

step "1/5 의존성"
command -v uv >/dev/null || pip -q install uv
uv sync -q

step "2/5 평가 자료"
make -s benign-stores
uv run python -m sigma_repair_agent.data.fetch sigma argfuscator attack-stix
uv run python scripts/build_evalset.py
uv run python scripts/check_evalset.py --files

step "3/5 모델 서버"
if [ "$ALLOW_CPU" = 1 ]; then cpu=(--cpu-only); else cpu=(); fi
uv run --with zstandard python scripts/install_ollama.py "$OLLAMA_DIR" "${cpu[@]}"
STARTED=0
# 어디서 멈추든 여기서 띄운 서버는 끈다.
trap '[ "$STARTED" = 0 ] || kill "$STARTED" 2>/dev/null || true' EXIT
if ! curl -sf "http://$OLLAMA_HOST/api/version" >/dev/null; then
  nohup "$OLLAMA" serve > "$CACHE/ollama-serve.log" 2>&1 &
  STARTED=$!
  for _ in $(seq 1 60); do curl -sf "http://$OLLAMA_HOST/api/version" >/dev/null && break; sleep 1; done
fi
curl -sf "http://$OLLAMA_HOST/api/version" || { echo "모델 서버가 뜨지 않았다"; tail -20 "$CACHE/ollama-serve.log"; exit 1; }
echo

# 끊겨도 남겨 둘 것(받은 응답, 끝난 조건의 결과)을 결과 폴더 아래에 둔다. 다시 돌리면 거기서
# 이어서 한다. 결과를 바꿀 수 있는 코드(패키지와 실행 스크립트)가 바뀌면 예전 것을 섞어 쓰지
# 않도록 그 코드의 지문별로 따로 둔다. 문서나 노트북만 바뀐 커밋에서는 그대로 이어서 한다.
# 거기에는 글로 된 파일만 둔다(실행 중에 쓰는 SQLite 파일은 저장소 폴더에 둔다).
CODE_FILES="src scripts/run_method.py scripts/install_ollama.py uv.lock data/evalset/evalset.sha256"
CODE=$(git ls-files -s $CODE_FILES | sha256sum | cut -c1-12)
if [ "$SPLIT" = eval ]; then
  # 시험용은 미리 굳혀 둔 코드로만 돌린다.
  if [ "$CODE" != "$(cat data/final-code.txt)" ] || ! git diff --quiet HEAD -- $CODE_FILES; then
    echo "시험용에 쓰기로 굳힌 코드와 다르다: 지금 $CODE, 굳힌 것 $(cat data/final-code.txt)"
    exit 1
  fi
fi
STATE=${STATE:-$OUT/sigma-repair-state}/$CODE
OTHER=$CACHE/runs/not-for-evaluation   # 동작 확인용 모델의 결과가 가는 곳
mkdir -p "$STATE/work" "$STATE/reports/llm" "$STATE/reports/runs" "$STATE/not-for-evaluation" \
  reports/llm reports/runs reports/kaggle "$OTHER"
cp -n "$STATE"/reports/llm/*.jsonl reports/llm/ 2>/dev/null || true
cp -n "$STATE"/reports/runs/*.json reports/runs/ 2>/dev/null || true
cp -n "$STATE"/not-for-evaluation/* "$OTHER"/ 2>/dev/null || true
# 앞선 세션이 시간 안에 못 끝낸 조건은 그때까지 받은 답을 저장소에 올려 두고 이어서 한다.
if [ -d "reports/partial/$CODE" ]; then cp -rn "reports/partial/$CODE"/. "$STATE/work/"; fi

# 방식, 모델, 숨긴 종류 → 실행 이름. run_method.py가 붙이는 이름과 같아야 한다.
# -c4는 채택 기준의 지금 판이다.
run_name() { if [ "$3" = "-" ]; then echo "$1-c4.$2"; else echo "$1-c4.$2-$3"; fi; }

finished() {  # 그 조건의 응답 파일과 결과 파일이 이미 있는가
  local name=$1
  # 필요한 답이 모두 저장돼 있어 새로 묻지 않고 만든 결과는 응답 파일이 따로 없다.
  git ls-files --error-unmatch "reports/runs/$name.$SPLIT.json" >/dev/null 2>&1 && return 0
  { [ -f "reports/llm/$name.$SPLIT.jsonl" ] && [ -f "reports/runs/$name.$SPLIT.json" ]; } ||
    { [ -f "$OTHER/$name.$SPLIT.jsonl" ] && [ -f "$OTHER/$name.$SPLIT.json" ]; }
}

pack() {  # 지금까지의 결과를 zip으로 묶는다. 조건 하나가 끝날 때마다 다시 묶는다
  # 여기서 만든 보고서만 옮긴다. 저장소에 이미 올라와 있는 조건의 것은 건드리지 않는다.
  local report
  for report in reports/runs/*.*."$SPLIT".json; do
    [ -f "$report" ] || continue
    git ls-files --error-unmatch "$report" >/dev/null 2>&1 || cp "$report" reports/kaggle/
  done
  # 동작 확인용 모델의 결과는 보고서 폴더 밖에 있다. 확인할 수 있게 함께 묶는다.
  cp "$OTHER"/* reports/kaggle/ 2>/dev/null || true
  {
    echo "commit: $(git rev-parse HEAD 2>/dev/null || echo unknown)"
    echo "code: $CODE"
    echo "date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "ollama: $("$OLLAMA" --version 2>&1 | tail -1)"
    echo "methods: $METHODS"
    echo "models: $MODELS"
    echo "conditions: $CONDITIONS"
    echo "context_length: $OLLAMA_CONTEXT_LENGTH"
    echo "finished: $*"
    echo "--- gpu"
    nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv 2>/dev/null || echo "no nvidia-smi"
  } > "reports/kaggle/run-info.$RUN_ID.txt"
  # 끝내지 못한 조건이 받은 답도 넣는다. 버리지 않고 다음에 이어서 쓴다.
  rm -rf reports/partial/now && mkdir -p reports/partial/now
  for report in "$STATE"/work/*."$SPLIT"; do
    [ -d "$report" ] && ! [ -f "reports/runs/$(basename "$report").json" ] || continue
    cp -r "$report" reports/partial/now/
  done
  python3 - "$ZIP" "$CODE" <<'PY'
import os, sys, zipfile
from pathlib import Path
partial = sys.argv[1] + ".part"
with zipfile.ZipFile(partial, "w", zipfile.ZIP_DEFLATED) as out:
    for folder in ("reports/llm", "reports/kaggle"):
        for path in sorted(Path(folder).glob("*")):
            if path.is_file():
                out.write(path, str(path))
    now = Path("reports/partial/now")
    for path in sorted(now.rglob("*.jsonl")):
        out.write(path, f"reports/partial/{sys.argv[2]}/{path.relative_to(now)}")
os.replace(partial, sys.argv[1])
PY
}

step "4/5 실행"
mkdir -p "$OUT"
# 결과를 바꿀 수 있는 코드가 달라진 뒤에 다시 돌리면, 앞서 만든 zip을 덮어쓰지 않고 이름을 바꿔
# 둔다. 그 안의 결과는 예전 코드로 받은 것이라 새 zip에는 들어가지 않는다.
ZIP=$OUT/$ZIP_NAME
if [ -f "$ZIP" ] && [ "$(cat "$ZIP.code" 2>/dev/null)" != "$CODE" ]; then
  mv "$ZIP" "${ZIP%.zip}.before-$CODE.zip"
  echo "앞서 만든 결과 파일을 남겨 두었다: ${ZIP%.zip}.before-$CODE.zip"
fi
echo "$CODE" > "$ZIP.code"
DONE=""
late=0   # 1이면 시간이 다 돼서 멈췄다
for model in $MODELS; do
  todo=""   # 아직 돌리지 않은 "방식:숨긴 종류"들
  for method in $METHODS; do
    for kind in $CONDITIONS; do
      # 찾아온 자료를 주지 않는 방식에는 숨길 자료가 없어 조건이 하나뿐이다.
      case "$method:$kind" in *_nosearch*:-) ;; *_nosearch*) continue ;; esac
      if finished "$(run_name "$method" "$model" "$kind")"; then
        echo "--- $method, $model, 숨긴 종류: $kind: 이미 끝났다. 건너뛴다"
        DONE="$DONE $(run_name "$method" "$model" "$kind")"
      else
        todo="$todo $method:$kind"
      fi
    done
  done
  [ -n "$todo" ] || continue
  served=$(uv run python -c "from sigma_repair_agent.llm.models import load_profiles as p; print(p()['$model'].served)")
  uv run python scripts/get_model.py "$model" --ollama "$OLLAMA" --discard-file
  # 모델을 올려 보고, GPU에 올라갔는지 확인한다. CPU로 몇 시간씩 도는 일을 막는다.
  curl -sf "http://$OLLAMA_HOST/api/generate" -d "{\"model\": \"$served\", \"prompt\": \"hi\", \"stream\": false, \"options\": {\"num_predict\": 1}}" >/dev/null
  "$OLLAMA" ps | tee "reports/kaggle/$model.ps.txt"
  if [ "$ALLOW_CPU" != 1 ] && ! "$OLLAMA" ps | grep -q "100% GPU"; then
    echo "모델이 전부 GPU에 올라가지 않았다. 노트북 설정의 Accelerator가 GPU T4 x2인지 확인한다."
    echo "설정이 맞는데도 이 메시지가 나오면 위의 표(PROCESSOR 칸)를 그대로 알려 준다."
    exit 1
  fi
  for pair in $todo; do
    method=${pair%%:*}; kind=${pair#*:}
    withhold=(); [ "$kind" = "-" ] || withhold=(--withhold "$kind")
    name=$(run_name "$method" "$model" "$kind")
    echo "--- $method, $model, 숨긴 종류: $kind"
    left=$((DEADLINE - SECONDS)); code=0
    [ "$left" -gt 0 ] || { late=1; break; }
    timeout -k 60 "$left" uv run python scripts/run_method.py "${final[@]}" --method "$method" --model "$model" \
      --llm-url "http://$OLLAMA_HOST/v1" --split "$SPLIT" --jobs 1 --benign $STORES \
      --work-dir "$STATE/work" "${withhold[@]}" ${FIRST:+--first "$FIRST"} || code=$?
    if [ "$code" = 124 ] || [ "$code" = 137 ]; then late=1; break; fi
    if [ "$code" != 0 ]; then
      pack $DONE   # 오류로 멈춰도 그때까지 받은 답은 버리지 않는다
      echo "오류로 멈췄다(코드 $code). 받은 답은 여기에 있다: $ZIP"
      exit "$code"
    fi
    cp "reports/llm/$name.$SPLIT.jsonl" "$STATE/reports/llm/" 2>/dev/null || true
    cp "reports/runs/$name.$SPLIT.json" "$STATE/reports/runs/" 2>/dev/null || true
    cp "$OTHER/$name.$SPLIT".* "$STATE/not-for-evaluation/" 2>/dev/null || true
    DONE="$DONE $name"
    pack $DONE
    echo "    여기까지의 결과: $ZIP"
  done
  "$OLLAMA" rm "$served" >/dev/null
  [ "$late" = 0 ] || break
done

step "5/5 결과 묶기"
pack $DONE
python3 -c "import sys, zipfile; print('\n'.join(zipfile.ZipFile(sys.argv[1]).namelist()))" "$ZIP"
echo
[ "$late" = 0 ] || echo "시간이 다 돼서 멈췄다. 받은 답은 아래 파일에 있고, 이어서 돌릴 수 있다."
echo "끝. 결과 파일: $ZIP"
