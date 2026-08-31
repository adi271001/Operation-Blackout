from typing import Optional, List
from pydantic import BaseModel, Field, field_validator


class JoinRequest(BaseModel):
    role: str = Field(pattern="^(white|red|blue)$")
    team_name: Optional[str] = None
    passcode: Optional[str] = None

    @field_validator("team_name")
    @classmethod
    def team_name_required_for_blue(cls, v, info):
        role = info.data.get("role")
        if role == "blue" and (not v or not v.strip()):
            raise ValueError("team_name is required for the blue role")
        return v.strip() if v else v


class JoinResponse(BaseModel):
    token: str
    role: str
    team_id: Optional[str] = None
    team_name: Optional[str] = None


class ActionSubmit(BaseModel):
    action_key: str
    justification: str
    linked_alert_id: Optional[str] = None

    @field_validator("justification")
    @classmethod
    def justification_min_length(cls, v):
        words = v.strip().split()
        if len(words) < 12:
            raise ValueError(
                "Justification must be at least 12 words — explain what you observed "
                "and why this action is the right response."
            )
        return v.strip()


class InjectCreate(BaseModel):
    title: str
    prompt: str


class AdvanceRequest(BaseModel):
    team_id: str
    technique_id: str


class InjectResponseSubmit(BaseModel):
    inject_id: str
    response: str

    @field_validator("response")
    @classmethod
    def response_min_length(cls, v):
        words = v.strip().split()
        if len(words) < 20:
            raise ValueError("Your response must be at least 20 words.")
        return v.strip()


class ReportSubmit(BaseModel):
    root_cause: str
    timeline_summary: str
    recommendations: str

    @field_validator("root_cause", "timeline_summary", "recommendations")
    @classmethod
    def min_length(cls, v):
        words = v.strip().split()
        if len(words) < 15:
            raise ValueError("Each section must be at least 15 words.")
        return v.strip()


class ReviewSubmit(BaseModel):
    score_delta: int = 0
    notes: Optional[str] = None
