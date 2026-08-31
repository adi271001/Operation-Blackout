import uuid
from datetime import datetime

from sqlalchemy import (
    Column, String, Integer, Boolean, DateTime, ForeignKey, Text, JSON
)
from sqlalchemy.orm import relationship

from .database import Base


def gen_id():
    return str(uuid.uuid4())


class Session(Base):
    """A logged-in participant: white, red, or a named blue team member."""
    __tablename__ = "sessions"

    token = Column(String, primary_key=True, default=gen_id)
    role = Column(String, nullable=False)       # white | red | blue
    team_id = Column(String, ForeignKey("teams.id"), nullable=True)
    display_name = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    team = relationship("Team", back_populates="sessions")


class Team(Base):
    __tablename__ = "teams"

    id = Column(String, primary_key=True, default=gen_id)
    name = Column(String, unique=True, nullable=False)
    security_score = Column(Integer, default=100)
    continuity_score = Column(Integer, default=100)
    created_at = Column(DateTime, default=datetime.utcnow)

    sessions = relationship("Session", back_populates="team")
    actions = relationship("BlueAction", back_populates="team")
    inject_responses = relationship("InjectResponse", back_populates="team")
    report = relationship("IncidentReport", back_populates="team", uselist=False)
    alerts = relationship("Alert", back_populates="team")
    attack_state = relationship("TeamAttackState", back_populates="team", uselist=False)


class IncidentState(Base):
    """Singleton row (id=1) holding the current phase of the whole exercise."""
    __tablename__ = "incident_state"

    id = Column(Integer, primary_key=True, default=1)
    phase = Column(String, default="setup")     # setup | live | paused | ended
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class TeamAttackState(Base):
    """Per-team attack progress — each Blue Team is attacked independently."""
    __tablename__ = "team_attack_state"

    team_id = Column(String, ForeignKey("teams.id"), primary_key=True)
    stage_index = Column(Integer, default=-1)
    cooldown_until = Column(DateTime, nullable=True)
    last_technique_style = Column(String, nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    team = relationship("Team", back_populates="attack_state")


class Alert(Base):
    """One row per attack stage successfully triggered against a specific team."""
    __tablename__ = "alerts"

    id = Column(String, primary_key=True, default=gen_id)
    team_id = Column(String, ForeignKey("teams.id"), nullable=False)
    stage_id = Column(String, nullable=False)
    stage_index = Column(Integer, nullable=False)
    severity = Column(String, nullable=False)
    title = Column(String, nullable=False)
    description = Column(Text, nullable=False)
    evidence_key = Column(String, nullable=False)
    technique_style = Column(String, nullable=True)   # aggressive | stealthy
    triggered_by = Column(String, nullable=True)       # session token
    created_at = Column(DateTime, default=datetime.utcnow)

    team = relationship("Team", back_populates="alerts")


class AttackAttempt(Base):
    """Audit trail of every Red Team attempt, successful or not."""
    __tablename__ = "attack_attempts"

    id = Column(String, primary_key=True, default=gen_id)
    team_id = Column(String, ForeignKey("teams.id"), nullable=False)
    stage_id = Column(String, nullable=False)
    technique_id = Column(String, nullable=False)
    technique_style = Column(String, nullable=False)
    success = Column(Boolean, nullable=False)
    blocked_by = Column(String, nullable=True)   # blue action_key that caused an auto-block, if any
    detected = Column(Boolean, default=False)    # whether a failed attempt still raised a low-signal alert
    triggered_by = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class BlueAction(Base):
    """A containment/response action taken by a Blue Team, with required justification."""
    __tablename__ = "blue_actions"

    id = Column(String, primary_key=True, default=gen_id)
    team_id = Column(String, ForeignKey("teams.id"), nullable=False)
    action_key = Column(String, nullable=False)
    label = Column(String, nullable=False)
    justification = Column(Text, nullable=False)
    linked_alert_id = Column(String, ForeignKey("alerts.id"), nullable=True)
    security_delta = Column(Integer, default=0)
    continuity_delta = Column(Integer, default=0)
    reviewed = Column(Boolean, default=False)
    review_notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    team = relationship("Team", back_populates="actions")


class Inject(Base):
    """A White Team-authored scenario twist that requires a written Blue Team response."""
    __tablename__ = "injects"

    id = Column(String, primary_key=True, default=gen_id)
    title = Column(String, nullable=False)
    prompt = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

    responses = relationship("InjectResponse", back_populates="inject")


class InjectResponse(Base):
    __tablename__ = "inject_responses"

    id = Column(String, primary_key=True, default=gen_id)
    inject_id = Column(String, ForeignKey("injects.id"), nullable=False)
    team_id = Column(String, ForeignKey("teams.id"), nullable=False)
    response = Column(Text, nullable=False)
    score_awarded = Column(Integer, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    inject = relationship("Inject", back_populates="responses")
    team = relationship("Team", back_populates="inject_responses")


class IncidentReport(Base):
    """The final written incident report each team submits during debrief."""
    __tablename__ = "incident_reports"

    id = Column(String, primary_key=True, default=gen_id)
    team_id = Column(String, ForeignKey("teams.id"), unique=True, nullable=False)
    root_cause = Column(Text, nullable=False)
    timeline_summary = Column(Text, nullable=False)
    recommendations = Column(Text, nullable=False)
    score_awarded = Column(Integer, nullable=True)
    submitted_at = Column(DateTime, default=datetime.utcnow)

    team = relationship("Team", back_populates="report")


class AuditLog(Base):
    __tablename__ = "audit_log"

    id = Column(String, primary_key=True, default=gen_id)
    kind = Column(String, nullable=False)     # system | alert | action | inject | report
    payload = Column(JSON, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
