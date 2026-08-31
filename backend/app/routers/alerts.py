from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session as DBSession

from .. import models
from ..database import get_db
from ..deps import get_session
from ..seed import EVIDENCE

router = APIRouter(tags=["alerts"])


@router.get("/alerts")
def list_alerts(
    team_id: Optional[str] = None,
    db: DBSession = Depends(get_db),
    session: models.Session = Depends(get_session),
):
    query = db.query(models.Alert)
    if session.role == "blue":
        query = query.filter_by(team_id=session.team_id)
    elif team_id:
        query = query.filter_by(team_id=team_id)
    alerts = query.order_by(models.Alert.created_at).all()

    out = []
    for a in alerts:
        team = db.get(models.Team, a.team_id)
        out.append({
            "id": a.id,
            "team_id": a.team_id,
            "team": team.name if team else "?",
            "severity": a.severity,
            "title": a.title,
            "description": a.description,
            "evidence_key": a.evidence_key,
            "stage_index": a.stage_index,
            "created_at": a.created_at.isoformat(),
        })
    return out


@router.get("/evidence/{key}")
def get_evidence(
    key: str,
    team_id: Optional[str] = None,
    db: DBSession = Depends(get_db),
    session: models.Session = Depends(get_session),
):
    if key not in EVIDENCE:
        raise HTTPException(404, "Unknown evidence key")

    target_team_id = session.team_id if session.role == "blue" else team_id
    if not target_team_id:
        raise HTTPException(400, "team_id is required for white/red roles")

    unlocked = db.query(models.Alert).filter_by(evidence_key=key, team_id=target_team_id).first()
    if not unlocked:
        raise HTTPException(403, "This evidence has not been unlocked yet")
    return {"key": key, **EVIDENCE[key]}
