from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session as DBSession

from .. import models, schemas
from ..database import get_db
from ..config import ORGANIZER_PASSCODE, RED_TEAM_PASSCODE

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/join", response_model=schemas.JoinResponse)
def join(req: schemas.JoinRequest, db: DBSession = Depends(get_db)):
    if req.role == "white":
        if not req.passcode or req.passcode != ORGANIZER_PASSCODE:
            raise HTTPException(status_code=403, detail="Incorrect organizer passcode")
    elif req.role == "red":
        if not req.passcode or req.passcode != RED_TEAM_PASSCODE:
            raise HTTPException(status_code=403, detail="Incorrect Red Team passcode")

    team = None
    if req.role == "blue":
        team = db.query(models.Team).filter_by(name=req.team_name).first()
        if not team:
            team = models.Team(name=req.team_name)
            db.add(team)
            db.commit()
            db.refresh(team)
            db.add(models.AuditLog(kind="system", payload={"msg": f"{team.name} joined the exercise."}))
            db.commit()

    session = models.Session(role=req.role, team_id=team.id if team else None,
                              display_name=req.team_name)
    db.add(session)
    db.commit()

    return schemas.JoinResponse(
        token=session.token,
        role=session.role,
        team_id=team.id if team else None,
        team_name=team.name if team else None,
    )
