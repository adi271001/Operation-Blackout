from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session as DBSession

from .. import models, schemas
from ..database import get_db
from ..deps import require_role
from ..ws import manager

router = APIRouter(prefix="/injects", tags=["injects"])


@router.get("")
def list_injects(db: DBSession = Depends(get_db)):
    rows = db.query(models.Inject).order_by(models.Inject.created_at).all()
    return [{"id": i.id, "title": i.title, "prompt": i.prompt, "created_at": i.created_at.isoformat()} for i in rows]


@router.post("")
async def create_inject(
    body: schemas.InjectCreate,
    session: models.Session = Depends(require_role("white")),
    db: DBSession = Depends(get_db),
):
    inject = models.Inject(title=body.title, prompt=body.prompt)
    db.add(inject)
    db.add(models.AuditLog(kind="inject", payload={"title": body.title}))
    db.commit()
    db.refresh(inject)
    await manager.broadcast({"type": "inject", "id": inject.id, "title": inject.title, "prompt": inject.prompt})
    return {"id": inject.id}


@router.post("/respond")
async def respond(
    body: schemas.InjectResponseSubmit,
    session: models.Session = Depends(require_role("blue")),
    db: DBSession = Depends(get_db),
):
    inject = db.get(models.Inject, body.inject_id)
    if not inject:
        raise HTTPException(404, "Inject not found")
    existing = (
        db.query(models.InjectResponse)
        .filter_by(inject_id=body.inject_id, team_id=session.team_id)
        .first()
    )
    if existing:
        raise HTTPException(400, "Your team already responded to this inject")

    resp = models.InjectResponse(inject_id=body.inject_id, team_id=session.team_id, response=body.response)
    db.add(resp)
    db.commit()
    await manager.broadcast({"type": "inject_response", "inject_id": body.inject_id, "team_id": session.team_id})
    return {"ok": True}


@router.get("/responses")
def list_responses(
    session: models.Session = Depends(require_role("white")),
    db: DBSession = Depends(get_db),
):
    rows = db.query(models.InjectResponse).all()
    out = []
    for r in rows:
        team = db.get(models.Team, r.team_id)
        out.append({
            "id": r.id, "inject_id": r.inject_id, "team": team.name if team else "?",
            "response": r.response, "score_awarded": r.score_awarded,
            "created_at": r.created_at.isoformat(),
        })
    return out


@router.post("/responses/{response_id}/score")
async def score_response(
    response_id: str,
    body: schemas.ReviewSubmit,
    session: models.Session = Depends(require_role("white")),
    db: DBSession = Depends(get_db),
):
    resp = db.get(models.InjectResponse, response_id)
    if not resp:
        raise HTTPException(404, "Response not found")
    team = db.get(models.Team, resp.team_id)
    team.security_score = max(0, min(100, team.security_score + body.score_delta))
    resp.score_awarded = body.score_delta
    db.commit()
    await manager.broadcast({"type": "review", "team": team.name, "security_score": team.security_score})
    return {"ok": True}
