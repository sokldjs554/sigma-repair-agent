from fastapi import FastAPI, Response

from sigma_repair_agent import __version__
from sigma_repair_agent.config import get_settings
from sigma_repair_agent.db.connection import ping

app = FastAPI(title="sigma-repair-agent", version=__version__)


@app.get("/healthz")
def healthz(response: Response) -> dict[str, str]:
    """프로세스와 DB 상태. DB에 실제로 질의한 결과만 보고한다."""
    ok, reason = ping(get_settings().database_url)
    if not ok:
        response.status_code = 503
    return {"status": "ok" if ok else "degraded", "db": reason, "version": __version__}
