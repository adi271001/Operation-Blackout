from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session as DBSession

from .. import models, schemas
from ..database import get_db
from ..deps import require_role
from ..seed import BLUE_ACTIONS, BLUE_ACTIONS_BY_ID, BLUE_ACTION_LEARNING
from ..ws import manager

router = APIRouter(prefix="/actions", tags=["actions"])


@router.get("/catalog")
def catalog():
    return [dict(a, learning=BLUE_ACTION_LEARNING.get(a["id"], {})) for a in BLUE_ACTIONS]


@router.post("")
async def submit_action(
    body: schemas.ActionSubmit,
    session: models.Session = Depends(require_role("blue")),
    db: DBSession = Depends(get_db),
):
    action = BLUE_ACTIONS_BY_ID.get(body.action_key)
    if not action:
        raise HTTPException(404, "Unknown action")

    team = db.get(models.Team, session.team_id)
    if not team:
        raise HTTPException(400, "No team associated with this session")

    if body.linked_alert_id:
        alert = db.get(models.Alert, body.linked_alert_id)
        if not alert:
            raise HTTPException(404, "Linked alert not found")

    record = models.BlueAction(
        team_id=team.id,
        action_key=action["id"],
        label=action["label"],
        justification=body.justification,
        linked_alert_id=body.linked_alert_id,
        security_delta=action["sec"],
        continuity_delta=action["cont"],
    )
    db.add(record)

    team.security_score = max(0, min(100, team.security_score + action["sec"]))
    team.continuity_score = max(0, min(100, team.continuity_score + action["cont"]))

    db.add(models.AuditLog(kind="action", payload={"team": team.name, "action": action["label"]}))
    db.commit()
    db.refresh(record)

    await manager.broadcast({
        "type": "action",
        "team": team.name,
        "label": action["label"],
        "security_score": team.security_score,
        "continuity_score": team.continuity_score,
    })

    return {
        "id": record.id,
        "security_score": team.security_score,
        "continuity_score": team.continuity_score,
    }


@router.get("/all")
def all_actions(session: models.Session = Depends(require_role("white")), db: DBSession = Depends(get_db)):
    """White Team view: every action taken by every team, with justification, for review/scoring."""
    rows = db.query(models.BlueAction).order_by(models.BlueAction.created_at.desc()).all()
    out = []
    for r in rows:
        team = db.get(models.Team, r.team_id)
        out.append({
            "id": r.id, "team": team.name if team else "?", "label": r.label,
            "justification": r.justification, "security_delta": r.security_delta,
            "continuity_delta": r.continuity_delta, "reviewed": r.reviewed,
            "review_notes": r.review_notes, "created_at": r.created_at.isoformat(),
        })
    return out


@router.get("/mine")
def my_actions(session: models.Session = Depends(require_role("blue")), db: DBSession = Depends(get_db)):
    rows = db.query(models.BlueAction).filter_by(team_id=session.team_id).order_by(models.BlueAction.created_at.desc()).all()
    return [
        {
            "id": r.id, "label": r.label, "justification": r.justification,
            "security_delta": r.security_delta, "continuity_delta": r.continuity_delta,
            "reviewed": r.reviewed, "review_notes": r.review_notes,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("/{action_id}/review")
async def review_action(
    action_id: str,
    body: schemas.ReviewSubmit,
    session: models.Session = Depends(require_role("white")),
    db: DBSession = Depends(get_db),
):
    """White Team reads the justification text and can award/deduct bonus points for quality."""
    record = db.get(models.BlueAction, action_id)
    if not record:
        raise HTTPException(404, "Action not found")
    team = db.get(models.Team, record.team_id)
    team.security_score = max(0, min(100, team.security_score + body.score_delta))
    record.reviewed = True
    record.review_notes = body.notes
    db.commit()
    await manager.broadcast({"type": "review", "team": team.name, "security_score": team.security_score})
    return {"ok": True, "security_score": team.security_score}
