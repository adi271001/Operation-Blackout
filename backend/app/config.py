import os

# Anyone who knows this passcode can join as White Team (full incident control).
# Change this before running a real event — pass it via the ORGANIZER_PASSCODE
# env var (see docker-compose.yml) rather than editing the default here.
ORGANIZER_PASSCODE = os.getenv("ORGANIZER_PASSCODE", "changeme-blackout")

# Red Team access is protected separately from White Team control.
# Change RED_TEAM_PASSCODE via the environment before a real event.
RED_TEAM_PASSCODE = os.getenv("RED_TEAM_PASSCODE", "Red123#Team")

# How long a target team is "on cooldown" after a failed Red Team attempt
# against them, in seconds, before Red can try that team again.
ATTEMPT_COOLDOWN_SECONDS = int(os.getenv("ATTEMPT_COOLDOWN_SECONDS", "45"))
