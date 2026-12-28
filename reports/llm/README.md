# 저장된 모델 응답

LLM을 쓰는 방식을 돌릴 때 모델이 한 답을 그대로 쌓아 둔 파일이다. 한 줄이 응답 하나다.
이 파일이 있으면 GPU 없이도 같은 실행을 그대로 재생할 수 있다
(`scripts/run_method.py`에 `--llm-url`을 주지 않으면 재생한다).

| 항목 | 뜻 |
|---|---|
| `key` | 요청(모델 이름, 지시문 전체, 설정)의 sha256. 같은 요청이면 같은 값이다 |
| `rule_id`, `rule_author` | 고치려던 Sigma 룰의 id와 저자 |
| `model`, `served_model` | 요청한 모델 이름과 서버가 답했다고 밝힌 모델 |
| `seconds`, `prompt_tokens`, `completion_tokens` | 걸린 시간과 토큰 수 |
| `text` | 모델의 답 전체. 고치지 않고 그대로 둔다 |

## 파일 이름

`방식.모델[-숨긴 종류].연습용또는시험용.jsonl`이다. 지금 판이 아닌 지시문으로 받은 응답은 방식 뒤에
판을 붙인다(`plain_rag-p1.…`은 지시문 1판). 판에 관한 설명은 `docs/repair.md`에 있다.

## 저작권 표시

`text`에는 [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma)의 룰을 고친 내용(룰의
`detection` 부분)이 들어 있다. 원래 룰은
[Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License)을 따르며,
룰마다 저자가 `rule_author`에, 룰의 id가 `rule_id`에 적혀 있다. 고친 내용은 모델이 쓴 것이고
원저자가 쓰거나 확인한 것이 아니다.
