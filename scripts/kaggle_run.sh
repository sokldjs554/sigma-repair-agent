#!/usr/bin/env bash
# GPU가 있는 무료 노트북(Kaggle)에서 LLM을 쓰는 방식을 돌리고, 모델의 응답을 묶어 낸다.
#
#   bash scripts/kaggle_run.sh
#
# 하는 일: 의존성 설치 → 평가 자료 준비 → 모델 서버 설치와 실행 → 모델마다 (받기 → 실행 → 지우기)
# → 응답 파일을 zip으로 묶기. 중간에 끊겨도 다시 돌리면 이미 받은 응답은 다시 묻지 않는다.
#
# 바꿀 수 있는 값(환경 변수):
#   MODELS      돌릴 모델들                      (기본: "qwen3-14b phi-4")
#   CONDITIONS  숨길 변형 종류들. "-"는 숨기지 않음 (기본: "- rename relocate option_char quote_insert")
#   OUT         결과 zip을 둘 폴더                (기본: /kaggle/working, 없으면 현재 폴더)
#   ALLOW_CPU   1이면 GPU가 없어도 돈다(동작 확인용)
#   FIRST       앞의 N문항만 돈다(동작 확인용 모델에서만 된다)
set -euo pipefail

MODELS=${MODELS:-"qwen3-14b phi-4"}
CONDITIONS=${CONDITIONS:-"- rename relocate option_char quote_insert"}
SPLIT=dev   # 시험용은 여기서 돌리지 않는다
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
if ! curl -sf "http://$OLLAMA_HOST/api/version" >/dev/null; then
  nohup "$OLLAMA" serve > "$CACHE/ollama-serve.log" 2>&1 &
  STARTED=$!
  for _ in $(seq 1 60); do curl -sf "http://$OLLAMA_HOST/api/version" >/dev/null && break; sleep 1; done
fi
curl -sf "http://$OLLAMA_HOST/api/version" || { echo "모델 서버가 뜨지 않았다"; tail -20 "$CACHE/ollama-serve.log"; exit 1; }
echo

step "4/5 실행"
mkdir -p reports/kaggle
for model in $MODELS; do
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
  for kind in $CONDITIONS; do
    withhold=(); [ "$kind" = "-" ] || withhold=(--withhold "$kind")
    echo "--- $model, 숨긴 종류: $kind"
    uv run python scripts/run_method.py --method plain_rag --model "$model" \
      --llm-url "http://$OLLAMA_HOST/v1" --split "$SPLIT" --jobs 1 --benign $STORES \
      "${withhold[@]}" ${FIRST:+--first "$FIRST"}
  done
  "$OLLAMA" rm "$served" >/dev/null
done

step "5/5 결과 묶기"
cp reports/runs/plain_rag.*."$SPLIT".json reports/kaggle/ 2>/dev/null || true
# 동작 확인용 모델의 결과는 보고서 폴더 밖에 있다. 확인할 수 있게 함께 묶는다.
cp "$CACHE"/runs/not-for-evaluation/* reports/kaggle/ 2>/dev/null || true
{
  echo "commit: $(git rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "ollama: $("$OLLAMA" --version 2>&1 | tail -1)"
  echo "models: $MODELS"
  echo "conditions: $CONDITIONS"
  echo "context_length: $OLLAMA_CONTEXT_LENGTH"
  echo "--- gpu"
  nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv 2>/dev/null || echo "no nvidia-smi"
} > reports/kaggle/run-info.txt
mkdir -p "$OUT"
rm -f "$OUT/sigma-repair-kaggle-output.zip"
python - "$OUT/sigma-repair-kaggle-output.zip" <<'PY'
import sys, zipfile
from pathlib import Path
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as out:
    for folder in ("reports/llm", "reports/kaggle"):
        for path in sorted(Path(folder).glob("*")):
            if path.is_file():
                out.write(path, str(path))
    print("\n".join(out.namelist()))
PY
[ "$STARTED" = 0 ] || kill "$STARTED" 2>/dev/null || true
echo
echo "끝. 결과 파일: $OUT/sigma-repair-kaggle-output.zip"
