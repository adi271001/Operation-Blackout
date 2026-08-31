from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session as DBSession

from .. import models, schemas
from ..database import get_db
from ..deps import require_role

router = APIRouter(prefix="/reports", tags=["reports"])


@router.post("")
def submit_report(
    body: schemas.ReportSubmit,
    session: models.Session = Depends(require_role("blue")),
    db: DBSession = Depends(get_db),
):
    existing = db.query(models.IncidentReport).filter_by(team_id=session.team_id).first()
    if existing:
        raise HTTPException(400, "Your team has already submitted a report")

    report = models.IncidentReport(
        team_id=session.team_id,
        root_cause=body.root_cause,
        timeline_summary=body.timeline_summary,
        recommendations=body.recommendations,
    )
    db.add(report)
    db.add(models.AuditLog(kind="report", payload={"team_id": session.team_id}))
    db.commit()
    return {"ok": True}


@router.get("")
def list_reports(session: models.Session = Depends(require_role("white")), db: DBSession = Depends(get_db)):
    rows = db.query(models.IncidentReport).all()
    out = []
    for r in rows:
        team = db.get(models.Team, r.team_id)
        out.append({
            "id": r.id, "team": team.name if team else "?",
            "root_cause": r.root_cause, "timeline_summary": r.timeline_summary,
            "recommendations": r.recommendations, "score_awarded": r.score_awarded,
            "submitted_at": r.submitted_at.isoformat(),
        })
    return out


@router.post("/{report_id}/score")
def score_report(
    report_id: str,
    body: schemas.ReviewSubmit,
    session: models.Session = Depends(require_role("white")),
    db: DBSession = Depends(get_db),
):
    report = db.get(models.IncidentReport, report_id)
    if not report:
        raise HTTPException(404, "Report not found")
    team = db.get(models.Team, report.team_id)
    team.security_score = max(0, min(100, team.security_score + body.score_delta))
    report.score_awarded = body.score_delta
    db.commit()
    return {"ok": True, "security_score": team.security_score}
