from fastapi import Header, HTTPException, Depends
from sqlalchemy.orm import Session as DBSession

from .database import get_db
from . import models


def get_session(
    x_session_token: str = Header(..., alias="X-Session-Token"),
    db: DBSession = Depends(get_db),
) -> models.Session:
    session = db.get(models.Session, x_session_token)
    if not session:
        raise HTTPException(status_code=401, detail="Invalid or expired session token")
    return session


def require_role(*roles):
    def _check(session: models.Session = Depends(get_session)):
        if session.role not in roles:
            raise HTTPException(status_code=403, detail=f"Requires role: {' or '.join(roles)}")
        return session
    return _check
