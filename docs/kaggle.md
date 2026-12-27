# Kaggle에서 모델 돌리기

LLM을 쓰는 방식은 GPU가 필요하다. 개발 장비에는 GPU가 없어서, 무료 GPU가 있는 Kaggle 노트북에서 돌리고 모델의 응답만 가져온다. 가져온 응답으로는 GPU 없이 같은 실행을 그대로 재생할 수 있다.

비용은 들지 않는다. 공개 모델과 공개 로그만 쓰고, 실제 시스템을 공격하거나 검사하지 않는다.

## 순서

1. Kaggle에서 **Create → New Notebook**을 누른다.
2. **File → Import Notebook → GitHub**에서 이 저장소의 `notebooks/kaggle_run.ipynb`를 고른다. 파일을 내려받아 **Upload**해도 된다.
3. 오른쪽 **Settings**에서 두 가지를 맞춘다.
   - Accelerator: **GPU T4 x2**
   - Internet: **On**
4. 위쪽의 **Save Version → Save & Run All (Commit)** 을 누른다. 창을 닫아도 끝까지 돈다.
   편집 화면에서 칸을 직접 실행하는 방식은 쓰지 않는다. 그 방식은 자리를 비우면 세션이 끊기고, 끊기면 파일이 사라진다([아래](#첫-실행에서-나온-문제)).
5. 끝나면 노트북의 **Output** 탭에서 `sigma-repair-kaggle-output.zip`을 받는다.
6. 압축을 풀고, 안의 `reports` 폴더를 GitHub 저장소 첫 화면에 끌어다 올린다(**Add file → Upload files**).

## 노트북이 하는 일

`scripts/kaggle_run.sh` 한 줄을 실행한다. 그 스크립트가 하는 일은 다음과 같다.

| 단계 | 내용 |
|---|---|
| 1. 의존성 | `uv`로 이 프로젝트의 파이썬 패키지를 설치한다 |
| 2. 평가 자료 | 정상 로그 두 묶음, Sigma 룰, 기법 설명을 받고 평가셋을 다시 만들어 커밋된 해시와 비교한다 |
| 3. 모델 서버 | Ollama의 정해진 판을 GitHub 릴리스에서 받아 띄운다 |
| 4. 실행 | 모델마다 파일을 받아 sha256을 확인하고, 연습용 문항에 다섯 가지 조건(모두 알려 줌, 네 종류를 하나씩 숨김)으로 돌린 뒤 모델을 지운다 |
| 5. 묶기 | 모델의 응답과 실행 정보를 zip으로 묶는다 |

지키는 것:

- **시험용 문항은 돌리지 않는다.** 스크립트에 연습용으로 고정되어 있다.
- **모델이 GPU에 올라가지 않으면 멈춘다.** CPU로 몇 시간씩 도는 일을 막는다.
- **조건 하나가 끝날 때마다 zip을 다시 묶는다.** 중간에 멈춰도 그때까지 끝난 조건의 결과는 `/kaggle/working`에 있다.
- **결과 폴더가 남아 있으면 이어서 돈다.** 받은 응답과 끝난 조건의 결과를 `/kaggle/working/sigma-repair-state/` 아래에 둔다. 다시 돌리면 끝난 조건은 건너뛰고, 하다 만 조건은 이미 받은 응답을 다시 묻지 않는다. 세션이 끊길 때 `/kaggle/working`까지 지워지면 이어서 할 것이 없으므로 처음부터 돈다.

모델을 나눠 돌릴 수도 있다. 실행 칸을 `!cd {REPO} && MODELS=phi-4 bash scripts/kaggle_run.sh`처럼 바꾸면 그 모델만 돈다. 결과 파일은 모델과 조건마다 따로 생기므로 나중에 합치면 된다.

## 모델

| 이름 | 파일 | 크기 | 라이선스 |
|---|---|---|---|
| `qwen3-14b` | [Qwen3-14B-GGUF](https://huggingface.co/Qwen/Qwen3-14B-GGUF)의 `Qwen3-14B-Q4_K_M.gguf` | 9.0GB | Apache-2.0 |
| `phi-4` | [phi-4-gguf](https://huggingface.co/microsoft/phi-4-gguf)의 `phi-4-Q4_K_S.gguf` | 8.4GB | MIT |

둘 다 승인 없이 받을 수 있는 공개 파일이다. 받는 판과 파일의 sha256은 [`models.yml`](../src/sigma_repair_agent/llm/models.yml)에 고정해 두었다. 둘 가운데 무엇을 쓸지는 연습용 결과로만 정한다.

## 확인한 것과 확인하지 못한 것

| | 상태 |
|---|---|
| 스크립트의 모든 단계 | 저장소를 새로 받아, GPU 없는 개발 장비에서 작은 모델(`qwen3-4b`)로 끝까지 돌려 확인했다. 준비 단계(1~3)는 5분쯤 걸렸다 |
| 끊긴 뒤 이어서 돌기 | 같은 장비에서 둘째 조건 도중에 실행을 죽이고 저장소를 통째로 지운 뒤, 결과 폴더만 남긴 채 다시 돌려 확인했다. 끝난 조건은 건너뛰었고, 하다 만 조건은 끊기기 전에 받은 응답 파일을 그대로 쓰고(파일이 바뀌지 않았다) 모델에는 남은 한 번만 물었다 |
| 모델 서버, 연결, 응답 저장과 재생 | 위와 같이 확인했다 |
| Kaggle의 GPU에서 도는지 | `qwen3-14b`는 사용자의 첫 실행에서 GPU 확인을 통과하고 조건 두 개를 끝냈다(로그로 확인). 그 실행은 세션이 끊겨 결과 파일이 남지 않았다. `phi-4`는 아직 돌려 보지 못했다 |
| 걸리는 시간 | 재 보지 못했다. 연습용은 조건 하나에 모델 호출이 15번 안팎이다 |
| Kaggle이 끊긴 세션의 `/kaggle/working`을 남겨 두는지 | **확인하지 못했다.** 개발 장비에서 Kaggle에 접속할 수 없다. 그래서 창을 닫아도 도는 방식(Save & Run All)을 쓴다 |

첫 실행에서 멈추면 노트북의 로그 마지막 부분을 그대로 알려 주면 된다.

## 첫 실행에서 나온 문제

| 증상 | 원인 | 고친 것 |
|---|---|---|
| 편집 화면에서 돌리다가 "Are you still there?" 창이 뜬 뒤 `Draft session error`로 끝났고, 그때까지 받은 응답이 모두 사라졌다 | 편집 화면의 세션은 한동안 조작이 없으면 끊긴다. 받은 응답을 저장소 폴더(임시 디스크) 안에만 두었고, zip은 맨 끝에 한 번만 묶었다 | 받은 응답과 끝난 조건의 결과를 `/kaggle/working` 아래에 두고, 조건 하나가 끝날 때마다 zip을 다시 묶는다. 다시 돌리면 남아 있는 것에서 이어서 한다. 안내는 창을 닫아도 도는 방식만 쓰도록 바꿨다 |
| 명령마다 `ModuleNotFoundError: No module named 'wrapt'`가 찍힌다 | Kaggle 이미지는 파이썬이 뜰 때마다 자기 설정 파일(`sitecustomize.py`)을 읽고, 그 파일이 `wrapt`를 찾는다. 이미지의 파이썬으로 만든 우리 환경에는 `wrapt`가 없다. 파이썬은 이 줄을 찍고 그대로 계속 돈다 | 이미지의 파이썬 대신 `uv`가 따로 받는 파이썬(3.13)을 쓴다. 그 파이썬은 Kaggle의 설정 파일을 읽지 않는다 |

## 다른 서버로 바꾸기

연결 대상은 "OpenAI 호환 채팅 API"를 말하는 서버면 된다. 주소만 바꾸면 된다.

```bash
uv run python scripts/run_method.py --method plain_rag --model qwen3-14b \
    --llm-url http://127.0.0.1:11434/v1 --split dev \
    --benign win7=data/cache/stores/win7.sqlite win10=data/cache/stores/win10.sqlite
```

API 열쇠가 필요한 서버는 환경 변수 `SIGMA_REPAIR_LLM_API_KEY`로 준다. 열쇠는 명령줄이나 파일에 적지 않는다. `--llm-url`을 빼면 저장된 응답(`reports/llm/`)만으로 재생한다. 저장된 응답이 없는 요청이 나오면 지어내지 않고 멈춘다.
