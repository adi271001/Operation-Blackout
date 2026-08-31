# Operation Blackout — backend

FastAPI + PostgreSQL + WebSockets.

## Run it

```bash
# set a real passcode before a real event — see "Organizer access" below
export ORGANIZER_PASSCODE=your-secret-here
docker compose up --build
```

API comes up on `http://localhost:8000` (interactive docs at `/docs`), Postgres on `5432`.

Without Docker:

```bash
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
export DATABASE_URL=postgresql+psycopg2://blackout:blackout@localhost:5432/blackout
export ORGANIZER_PASSCODE=your-secret-here
uvicorn app.main:app --reload
```

## Organizer access (White Team)

`POST /auth/join` with `role: "white"` now requires a `passcode` field
matching the `ORGANIZER_PASSCODE` environment variable. Anyone without it
gets a 403 and cannot start/pause/reset the incident, send injects, or
score submissions. Red and Blue joining is unchanged (no passcode).

**Set a real value before running an actual event** — the default
(`changeme-blackout`) is only there so the app runs out of the box in dev.

## Real-time

Connect to `ws://localhost:8000/ws`. You'll receive `{"type": "alert", ...}`,
`{"type": "action", ...}`, `{"type": "inject", ...}`, `{"type": "phase", ...}`,
`{"type": "reset"}` as they happen. Refetch the relevant list on any event
rather than trying to apply the payload as a diff.

## The attack model (Red Team)

Red Team no longer just clicks "next stage." Every Blue Team is attacked
**independently** and every attempt is a real decision:

1. **Pick a target.** `GET /incident/teams-overview` shows every team's
   current stage, whether they're on cooldown, and — critically — which
   defensive actions they've already taken (visible as action *types*,
   e.g. `rotate_creds`, not the written justification). Reading this list
   before acting is the point.
2. **Pick a technique.** `GET /incident/techniques?team_id=X` returns 2
   options for that team's next stage: an **aggressive** path (higher
   success, but a failure is often noticed) and a **stealthy** path (lower
   success, but failures usually go unnoticed). Success odds are already
   adjusted for that team's defenses — some Blue actions fully **block** a
   technique, others **weaken** it.
3. **Commit.** `POST /incident/advance {team_id, technique_id}` rolls the
   dice server-side. Three outcomes:
   - **Success** — the stage alert fires for that team, evidence unlocks.
   - **Failure, detected** — no stage progress, but a low-severity
     "suspicious but inconclusive" alert appears for that team, and the
     team goes on a cooldown (`ATTEMPT_COOLDOWN_SECONDS`, default 45s)
     during which Red can't try them again.
   - **Failure, undetected** — silent. Still costs the cooldown.
   - **Blocked** — if the team already took a fully-blocking action
     (e.g. `restore_backup` blocks the `backup` stage outright), the
     attempt auto-fails with no roll.

This means Red Team has to split attention across teams, adapt technique
choice to what each team has defended against, and live with the
consequences of a loud, failed attempt. See `STAGE_TECHNIQUES` and
`STAGE_BLOCKS` in `app/seed.py` to tune odds or add new blocking rules.

## Endpoints

| Method | Path | Role | Purpose |
|---|---|---|---|
| POST | `/auth/join` | any | Get a session token (white requires `passcode`) |
| GET | `/incident/state` | any | Current phase |
| POST | `/incident/start` `/pause` `/resume` `/end` `/reset` | white | Control the exercise |
| GET | `/incident/teams-overview` | white, red | Per-team stage, cooldown, defenses |
| GET | `/incident/techniques?team_id=` | white, red | Technique menu + odds for a team's next stage |
| POST | `/incident/advance` | white, red | Attempt a technique against a target team |
| GET | `/alerts?team_id=` | any | Alerts (blue is auto-scoped to their own team) |
| GET | `/evidence/{key}?team_id=` | any | Evidence content, 403 until unlocked for that team |
| GET | `/actions/catalog` | any | The 9 response actions and their score deltas |
| POST | `/actions` | blue | Submit a response action — requires ≥12 word justification |
| GET | `/actions/mine` | blue | Your team's action history |
| GET | `/actions/all` | white | Every team's actions + justifications, for review |
| POST | `/actions/{id}/review` | white | Award/deduct bonus points after reading a justification |
| GET/POST | `/injects` | white writes, any reads | Scenario twists broadcast to all teams |
| POST | `/injects/respond` | blue | Written response to an inject — requires ≥20 words |
| GET | `/injects/responses` | white | Read and score every team's inject responses |
| POST | `/injects/responses/{id}/score` | white | Score an inject response |
| POST | `/reports` | blue | Final incident report (root cause / timeline / recommendations) |
| GET | `/reports` | white | Read every team's report |
| POST | `/reports/{id}/score` | white | Score a report |
| GET | `/scoreboard` | any | Live team standings |

## Extending

- The `AttackAttempt` table already logs every attempt (success, failure,
  blocked, detected) — add a `GET /incident/attempts` endpoint if you want
  a full Red Team activity log for the post-event debrief.
- Want a third technique tier, or per-team custom scenarios? Add entries
  to `STAGE_TECHNIQUES` in `app/seed.py` — the router already reads the
  list generically.
- To let Blue Teams see *which* technique style was used against them
  (not just the resulting alert), the `Alert.technique_style` column is
  already populated — just add it to the `/alerts` response if you want
  that visible.


## Updated exercise features

- **Red Team password protection:** default exercise password is `Red123#Team`. Set `RED_TEAM_PASSCODE` in the environment to change it.
- **Red Team scoring:** +15 stealth success, +10 aggressive success, -3 detected failure, -2 blocked attempt, +25 for fully compromising a Blue target.
- **Red Team learning panels:** each technique includes high-level real-world context, ATT&CK mapping, a real incident/example, and reference links.
- **Blue Team response guidance:** every response action has a popup explaining what it does, when to use it, a real-world example, and reference material.
- **Learning resources:** Red and Blue views include MITRE ATT&CK, AWS, CISA and training-video links.

> The attack explanations are intentionally educational/high-level and are designed for the controlled Operation Blackout exercise rather than real-world intrusion instructions.
