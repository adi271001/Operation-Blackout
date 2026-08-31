from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session as DBSession

from .. import models
from ..database import get_db

router = APIRouter(tags=["scoreboard"])


@router.get("/scoreboard")
def scoreboard(db: DBSession = Depends(get_db)):
    teams = db.query(models.Team).order_by(models.Team.security_score.desc()).all()
    out = []
    for t in teams:
        out.append({
            "team": t.name,
            "security_score": t.security_score,
            "continuity_score": t.continuity_score,
            "actions_taken": len(t.actions),
            "report_submitted": t.report is not None,
        })
    return out
