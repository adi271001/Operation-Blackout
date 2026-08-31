import random
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session as DBSession

from .. import models
from ..database import get_db
from ..deps import require_role
from ..config import ATTEMPT_COOLDOWN_SECONDS
from ..schemas import AdvanceRequest
from ..seed import STAGES_BY_ID, STAGE_ORDER, STAGE_TECHNIQUES, STAGE_BLOCKS, TECHNIQUE_LEARNING
from ..ws import manager

router = APIRouter(prefix="/incident", tags=["incident"])


def _get_state(db: DBSession) -> models.IncidentState:
    state = db.get(models.IncidentState, 1)
    if not state:
        state = models.IncidentState(id=1, phase="setup")
        db.add(state)
        db.commit()
        db.refresh(state)
    return state


def _get_attack_state(db: DBSession, team_id: str) -> models.TeamAttackState:
    st = db.get(models.TeamAttackState, team_id)
    if not st:
        st = models.TeamAttackState(team_id=team_id, stage_index=-1)
        db.add(st)
        db.commit()
        db.refresh(st)
    return st


def _team_defenses(db: DBSession, team_id: str) -> set:
    rows = db.query(models.BlueAction.action_key).filter_by(team_id=team_id).distinct().all()
    return {r[0] for r in rows}


def _modified_success(stage_id: str, base_success: float, defenses: set):
    """Returns (success_chance, blocked_by_key_or_None)."""
    rule = STAGE_BLOCKS.get(stage_id, {})
    for action_key in rule.get("block", []):
        if action_key in defenses:
            return 0.0, action_key
    chance = base_success
    for action_key, factor in rule.get("weaken", {}).items():
        if action_key in defenses:
            chance *= factor
    return max(0.0, min(1.0, chance)), None


@router.get("/state")
def get_state(db: DBSession = Depends(get_db)):
    state = _get_state(db)
    return {"phase": state.phase}


@router.post("/start")
async def start(session: models.Session = Depends(require_role("white")), db: DBSession = Depends(get_db)):
    state = _get_state(db)
    if state.phase != "setup":
        raise HTTPException(400, "Incident already started")
    state.phase = "live"
    db.commit()
    await manager.broadcast({"type": "phase", "phase": "live"})
    return {"phase": state.phase}


@router.post("/pause")
async def pause(session: models.Session = Depends(require_role("white")), db: DBSession = Depends(get_db)):
    state = _get_state(db)
    state.phase = "paused"
    db.commit()
    await manager.broadcast({"type": "phase", "phase": "paused"})
    return {"phase": state.phase}


@router.post("/resume")
async def resume(session: models.Session = Depends(require_role("white")), db: DBSession = Depends(get_db)):
    state = _get_state(db)
    state.phase = "live"
    db.commit()
    await manager.broadcast({"type": "phase", "phase": "live"})
    return {"phase": state.phase}


@router.post("/end")
async def end(session: models.Session = Depends(require_role("white")), db: DBSession = Depends(get_db)):
    state = _get_state(db)
    state.phase = "ended"
    db.commit()
    await manager.broadcast({"type": "phase", "phase": "ended"})
    return {"phase": state.phase}


@router.post("/reset")
async def reset(session: models.Session = Depends(require_role("white")), db: DBSession = Depends(get_db)):
    db.query(models.Alert).delete()
    db.query(models.AttackAttempt).delete()
    db.query(models.TeamAttackState).delete()
    db.query(models.BlueAction).delete()
    db.query(models.InjectResponse).delete()
    db.query(models.Inject).delete()
    db.query(models.IncidentReport).delete()
    db.query(models.Team).update({models.Team.security_score: 100, models.Team.continuity_score: 100})
    state = _get_state(db)
    state.phase = "setup"
    db.commit()
    await manager.broadcast({"type": "reset"})
    return {"ok": True}


@router.get("/teams-overview")
def teams_overview(
    session: models.Session = Depends(require_role("white", "red")),
    db: DBSession = Depends(get_db),
):
    """What Red Team (and White Team) need to plan an attempt: each team's
    current stage, whether they're on cooldown, and what defenses they've
    put up (which techniques those defenses block or weaken)."""
    teams = db.query(models.Team).all()
    out = []
    now = datetime.utcnow()
    for t in teams:
        attack = _get_attack_state(db, t.id)
        defenses = sorted(_team_defenses(db, t.id))
        cooldown_remaining = 0
        if attack.cooldown_until and attack.cooldown_until > now:
            cooldown_remaining = int((attack.cooldown_until - now).total_seconds())
        next_stage_id = STAGE_ORDER[attack.stage_index + 1] if attack.stage_index + 1 < len(STAGE_ORDER) else None
        out.append({
            "team_id": t.id,
            "team": t.name,
            "stage_index": attack.stage_index,
            "next_stage": STAGES_BY_ID[next_stage_id]["name"] if next_stage_id else None,
            "cooldown_remaining": cooldown_remaining,
            "defenses": defenses,
            "security_score": t.security_score,
            "continuity_score": t.continuity_score,
        })
    return out


@router.get("/techniques")
def techniques_for_team(
    team_id: str,
    session: models.Session = Depends(require_role("white", "red")),
    db: DBSession = Depends(get_db),
):
    """The menu of techniques available for the next stage against a specific
    team, with success odds already adjusted for that team's defenses."""
    team = db.get(models.Team, team_id)
    if not team:
        raise HTTPException(404, "Team not found")
    attack = _get_attack_state(db, team_id)
    next_index = attack.stage_index + 1
    if next_index >= len(STAGE_ORDER):
        return {"stage": None, "techniques": []}

    stage_id = STAGE_ORDER[next_index]
    stage = STAGES_BY_ID[stage_id]
    defenses = _team_defenses(db, team_id)

    options = []
    for tech in STAGE_TECHNIQUES[stage_id]:
        chance, blocked_by = _modified_success(stage_id, tech["base_success"], defenses)
        options.append({
            "id": tech["id"],
            "style": tech["style"],
            "label": tech["label"],
            "desc": tech["desc"],
            "success_chance": round(chance * 100),
            "fail_detect_chance": round(tech["fail_detect_chance"] * 100),
            "blocked_by": blocked_by,
            "learning": TECHNIQUE_LEARNING.get(tech["id"], {}),
        })

    now = datetime.utcnow()
    cooldown_remaining = int((attack.cooldown_until - now).total_seconds()) if attack.cooldown_until and attack.cooldown_until > now else 0

    return {
        "stage": {"id": stage_id, "name": stage["name"], "cat": stage["cat"], "severity": stage["severity"]},
        "techniques": options,
        "cooldown_remaining": cooldown_remaining,
    }


@router.get("/red-score")
def red_score(session: models.Session = Depends(require_role("white", "red")), db: DBSession = Depends(get_db)):
    """Shared Red Team score and a transparent breakdown for the exercise."""
    attempts = db.query(models.AttackAttempt).all()
    score = 0
    successful = detected_failures = blocked = quiet_failures = 0
    for a in attempts:
        if a.success:
            successful += 1
            score += 15 if a.technique_style == "stealthy" else 10
        elif a.blocked_by:
            blocked += 1
            score -= 2
        elif a.detected:
            detected_failures += 1
            score -= 3
        else:
            quiet_failures += 1
    completed_targets = 0
    for st in db.query(models.TeamAttackState).all():
        if st.stage_index >= len(STAGE_ORDER) - 1:
            completed_targets += 1
    completion_bonus = completed_targets * 25
    score += completion_bonus
    return {
        "score": max(0, score),
        "successful_attempts": successful,
        "detected_failures": detected_failures,
        "blocked_attempts": blocked,
        "quiet_failures": quiet_failures,
        "completed_targets": completed_targets,
        "completion_bonus": completion_bonus,
        "rules": {
            "stealth_success": 15,
            "aggressive_success": 10,
            "detected_failure": -3,
            "blocked_attempt": -2,
            "quiet_failure": 0,
            "fully_compromised_target_bonus": 25,
        },
    }

@router.post("/advance")
async def advance(
    body: AdvanceRequest,
    session: models.Session = Depends(require_role("white", "red")),
    db: DBSession = Depends(get_db),
):
    state = _get_state(db)
    if state.phase != "live":
        raise HTTPException(400, "Incident is not live")

    team = db.get(models.Team, body.team_id)
    if not team:
        raise HTTPException(404, "Team not found")

    attack = _get_attack_state(db, body.team_id)
    now = datetime.utcnow()
    if attack.cooldown_until and attack.cooldown_until > now:
        remaining = int((attack.cooldown_until - now).total_seconds())
        raise HTTPException(400, f"{team.name} is on cooldown for {remaining}s after the last failed attempt")

    next_index = attack.stage_index + 1
    if next_index >= len(STAGE_ORDER):
        raise HTTPException(400, "This team has already been fully compromised")

    stage_id = STAGE_ORDER[next_index]
    stage = STAGES_BY_ID[stage_id]
    technique = next((t for t in STAGE_TECHNIQUES[stage_id] if t["id"] == body.technique_id), None)
    if not technique:
        raise HTTPException(404, "Unknown technique for this stage")

    defenses = _team_defenses(db, body.team_id)
    chance, blocked_by = _modified_success(stage_id, technique["base_success"], defenses)
    success = (random.random() < chance) if not blocked_by else False

    attempt = models.AttackAttempt(
        team_id=body.team_id, stage_id=stage_id, technique_id=technique["id"],
        technique_style=technique["style"], success=success, blocked_by=blocked_by,
        triggered_by=session.token,
    )

    result = {"success": success, "team": team.name, "stage_name": stage["name"], "blocked_by": blocked_by}

    if success:
        attack.stage_index = next_index
        attack.cooldown_until = None
        attack.last_technique_style = technique["style"]
        alert = models.Alert(
            team_id=body.team_id, stage_id=stage_id, stage_index=next_index,
            severity=stage["severity"], title=stage["title"], description=stage["desc"],
            evidence_key=stage["evidence"], technique_style=technique["style"],
            triggered_by=session.token,
        )
        db.add(alert)
        db.add(attempt)
        db.commit()
        db.refresh(alert)
        await manager.broadcast({
            "type": "alert", "team": team.name, "team_id": team.id,
            "alert": {
                "id": alert.id, "severity": alert.severity, "title": alert.title,
                "description": alert.description, "evidence_key": alert.evidence_key,
                "stage_name": stage["name"], "stage_index": next_index,
            },
        })
        result["message"] = f"Success — {stage['name']} achieved against {team.name}."
    else:
        attack.cooldown_until = now + timedelta(seconds=ATTEMPT_COOLDOWN_SECONDS)
        detected = False
        if blocked_by:
            result["message"] = f"Blocked — {team.name} already took an action that closes off this path."
        else:
            detected = random.random() < technique["fail_detect_chance"]
            if detected:
                low_alert = models.Alert(
                    team_id=body.team_id, stage_id=stage_id, stage_index=attack.stage_index,
                    severity="low", title="Suspicious but inconclusive activity",
                    description="An anomalous access attempt was logged but could not be attributed to a confirmed incident stage yet.",
                    evidence_key=stage["evidence"], technique_style=technique["style"],
                    triggered_by=session.token,
                )
                db.add(low_alert)
                result["message"] = f"Attempt failed against {team.name} — and it was noticed. A low-severity alert was raised."
            else:
                result["message"] = f"Attempt failed against {team.name} — quietly. No alert was raised, but you're on cooldown."
        attempt.detected = detected
        db.add(attempt)
        db.commit()
        if detected:
            await manager.broadcast({"type": "alert", "team": team.name, "team_id": team.id})

    return result
