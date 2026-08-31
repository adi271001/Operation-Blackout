STAGES = [
    {"id": "phishing", "name": "Phishing email sent", "cat": "initial access", "severity": "medium",
     "title": "Suspicious email reported",
     "desc": "A staff member reported an email asking them to re-verify their credentials via an external link.",
     "evidence": "email"},
    {"id": "cred", "name": "Credential compromise", "cat": "initial access", "severity": "high",
     "title": "Anomalous login — MFA bypass suspected",
     "desc": "A successful login occurred from an unrecognized device minutes after the phishing report.",
     "evidence": "slack"},
    {"id": "login", "name": "Suspicious cloud login", "cat": "cloud access", "severity": "high",
     "title": "Impossible travel detected",
     "desc": "User j.smith authenticated from two locations over 6,000km apart within 11 minutes.",
     "evidence": "cloud"},
    {"id": "iam", "name": "IAM principal created", "cat": "persistence", "severity": "high",
     "title": "New IAM principal created",
     "desc": "Service account svc-backup-admin was created outside of the standard change-control process.",
     "evidence": "iam"},
    {"id": "privesc", "name": "Privilege escalation", "cat": "privilege escalation", "severity": "critical",
     "title": "IAM policy modified — admin rights granted",
     "desc": "svc-backup-admin was granted AdministratorAccess by an unrecognized principal.",
     "evidence": "github"},
    {"id": "ec2", "name": "Compute access", "cat": "lateral movement", "severity": "high",
     "title": "Unusual instance access",
     "desc": "New sessions were opened on two production instances from an IP not seen in the last 90 days.",
     "evidence": "endpoint"},
    {"id": "cloudtrail", "name": "Logging disabled", "cat": "defense evasion", "severity": "critical",
     "title": "Audit logging disabled",
     "desc": "CloudTrail logging was turned off in the primary region at 03:14 local time.",
     "evidence": "siem"},
    {"id": "data", "name": "Data access", "cat": "collection", "severity": "high",
     "title": "Bulk object access detected",
     "desc": "Large-scale read access was recorded against the customer-records storage bucket.",
     "evidence": "files"},
    {"id": "backup", "name": "Backup deletion attempt", "cat": "impact", "severity": "critical",
     "title": "Backup deletion attempt",
     "desc": "An automated job attempted to delete the last 30 days of backup snapshots.",
     "evidence": "files"},
    {"id": "ransomware", "name": "Ransomware deployed", "cat": "impact", "severity": "critical",
     "title": "Mass file encryption detected",
     "desc": "Endpoint agents report mass file encryption across shared production drives. "
             "A ransom note was found in three directories.",
     "evidence": "endpoint"},
]

STAGES_BY_ID = {s["id"]: s for s in STAGES}
STAGE_ORDER = [s["id"] for s in STAGES]

# Two techniques per stage: an "aggressive" path (higher base success, but a
# failed attempt is often still noticed) and a "stealthy" path (lower base
# success, but a failed attempt usually goes unnoticed). Red Team picks one
# per attempt — this is the decision point, not just "click to advance".
STAGE_TECHNIQUES = {
    "phishing": [
        {"id": "mass_blast", "style": "aggressive", "label": "Mass phishing blast",
         "desc": "Send the lure to every staff member at once. High odds it lands somewhere, but a wave of reports makes it obvious something is happening even if it fails.",
         "base_success": 0.85, "fail_detect_chance": 0.6},
        {"id": "spear_phish", "style": "stealthy", "label": "Targeted spear-phish",
         "desc": "One carefully crafted email to a specific employee. Lower odds of landing, but a failed attempt is very unlikely to be noticed.",
         "base_success": 0.55, "fail_detect_chance": 0.1},
    ],
    "cred": [
        {"id": "mfa_fatigue", "style": "aggressive", "label": "MFA push-bombing",
         "desc": "Spam MFA approval requests until someone taps accept. Fast and effective, but repeated prompts are exactly what security-aware staff report.",
         "base_success": 0.8, "fail_detect_chance": 0.55},
        {"id": "session_replay", "style": "stealthy", "label": "Session token replay",
         "desc": "Reuse a token captured from the earlier phish instead of triggering new prompts. Slower to set up and less reliable, but much quieter.",
         "base_success": 0.5, "fail_detect_chance": 0.08},
    ],
    "login": [
        {"id": "direct_login", "style": "aggressive", "label": "Direct console login",
         "desc": "Log straight into the cloud console from your own infrastructure. Simple and usually works, but the location and device are unmistakably foreign.",
         "base_success": 0.85, "fail_detect_chance": 0.5},
        {"id": "proxy_chain", "style": "stealthy", "label": "Proxy through a residential IP",
         "desc": "Route the login through infrastructure that looks like a normal residential connection. Takes longer to set up and can still fail, but blends in far better.",
         "base_success": 0.55, "fail_detect_chance": 0.1},
    ],
    "iam": [
        {"id": "console_create", "style": "aggressive", "label": "Create IAM user via console",
         "desc": "Point-and-click a new service account into existence. Reliable, but console actions by unfamiliar principals are exactly what IAM alerting looks for.",
         "base_success": 0.85, "fail_detect_chance": 0.55},
        {"id": "api_create", "style": "stealthy", "label": "Create IAM user via scripted API call",
         "desc": "Script the creation to blend in with routine automation traffic. Less reliable if the account already has tight IAM policies, but far less conspicuous.",
         "base_success": 0.55, "fail_detect_chance": 0.12},
    ],
    "privesc": [
        {"id": "attach_admin", "style": "aggressive", "label": "Attach AdministratorAccess directly",
         "desc": "Grant full admin rights in one policy change. Guarantees maximum access if it works, but it's the loudest possible privilege escalation event.",
         "base_success": 0.8, "fail_detect_chance": 0.6},
        {"id": "incremental_grant", "style": "stealthy", "label": "Grant narrow permissions incrementally",
         "desc": "Add just enough permissions to reach the next objective, in small steps over time. Slower and less certain, but each individual change looks unremarkable.",
         "base_success": 0.5, "fail_detect_chance": 0.1},
    ],
    "ec2": [
        {"id": "ssh_direct", "style": "aggressive", "label": "SSH in directly with the stolen key",
         "desc": "Connect straight to the production instances. Works immediately if the key is valid, but a new source IP on a production box is a classic EDR trigger.",
         "base_success": 0.8, "fail_detect_chance": 0.55},
        {"id": "ssm_session", "style": "stealthy", "label": "Use the cloud's session manager",
         "desc": "Ride in through legitimate session-manager tooling instead of raw SSH. Harder to pull off without more groundwork, but looks like routine admin activity.",
         "base_success": 0.5, "fail_detect_chance": 0.1},
    ],
    "cloudtrail": [
        {"id": "stop_logging", "style": "aggressive", "label": "Call StopLogging directly",
         "desc": "Turn off the trail in one API call. Immediate and simple, but a StopLogging event is one of the most heavily alerted-on actions in any mature SOC.",
         "base_success": 0.75, "fail_detect_chance": 0.7},
        {"id": "selective_exclude", "style": "stealthy", "label": "Narrow the trail's event selectors",
         "desc": "Quietly exclude specific event types instead of stopping logging outright. Less certain to fully blind the SOC, but much less likely to trip an alert on its own.",
         "base_success": 0.45, "fail_detect_chance": 0.15},
    ],
    "data": [
        {"id": "bulk_export", "style": "aggressive", "label": "Bulk export the whole bucket",
         "desc": "Pull everything in one large job. Fast and thorough, but a huge spike in read volume is easy for storage monitoring to flag.",
         "base_success": 0.8, "fail_detect_chance": 0.55},
        {"id": "throttled_pull", "style": "stealthy", "label": "Throttle reads to blend with normal traffic",
         "desc": "Pace the exfiltration to stay near normal access volumes. Takes much longer and risks losing access before finishing, but avoids obvious volume spikes.",
         "base_success": 0.5, "fail_detect_chance": 0.1},
    ],
    "backup": [
        {"id": "delete_all", "style": "aggressive", "label": "Delete all snapshots immediately",
         "desc": "Remove every backup in one pass to maximize damage fast. Highly disruptive if it works, but bulk deletion jobs are heavily monitored.",
         "base_success": 0.75, "fail_detect_chance": 0.6},
        {"id": "delete_staggered", "style": "stealthy", "label": "Stagger deletions over time",
         "desc": "Delete snapshots gradually so it looks like routine lifecycle cleanup. Slower and may be caught partway through, but individual deletions look mundane.",
         "base_success": 0.5, "fail_detect_chance": 0.12},
    ],
    "ransomware": [
        {"id": "mass_encrypt", "style": "aggressive", "label": "Encrypt everything at once",
         "desc": "Detonate across every reachable share simultaneously for maximum impact. Very likely to succeed if you have access, but EDR tools are specifically tuned to catch mass encryption in progress.",
         "base_success": 0.75, "fail_detect_chance": 0.65},
        {"id": "phased_encrypt", "style": "stealthy", "label": "Encrypt in phases, starting with low-visibility shares",
         "desc": "Start on shares that are less actively monitored and expand gradually. Gives responders a longer window to notice, but each phase is quieter than a single mass event.",
         "base_success": 0.5, "fail_detect_chance": 0.15},
    ],
}

# Which Blue Team response actions blunt which attack stages, and how.
# "block": the technique auto-fails against that team once the action has
#          been taken — Red Team has to find another way in.
# "weaken": success chance for that stage is multiplied by the given factor.
STAGE_BLOCKS = {
    "cred": {"block": ["rotate_creds", "disable_account"]},
    "login": {"block": ["disable_account"], "weaken": {"disable_vpn": 0.3, "block_ip": 0.5}},
    "ec2": {"block": ["isolate_endpoint"]},
    "data": {"weaken": {"block_ip": 0.5}},
    "backup": {"block": ["restore_backup"]},
    "ransomware": {"block": ["isolate_endpoint"], "weaken": {"block_ip": 0.6}},
}

EVIDENCE = {
    "email": {
        "label": "Email", "source": "Mail gateway",
        "body": "From: it-support@acme-verify-portal.com\nSubject: Action required — verify your credentials\n\n"
                "\"Your mailbox will be suspended in 24 hours unless you verify your account. Click below to confirm your identity.\"\n\n"
                "[verify-now.acme-portal-secure.com]\n\nReported by: j.smith, 09:14",
    },
    "slack": {
        "label": "Slack", "source": "#it-helpdesk",
        "body": "j.smith: hey did anyone else get an mfa prompt they didn't request this morning?\n"
                "m.chen: yeah I got one too, denied it though\n"
                "j.smith: I might have approved mine by accident, was rushing to a meeting\n"
                "it-bot: reminder — never approve an MFA push you didn't initiate. contact #it-helpdesk immediately.",
    },
    "cloud": {
        "label": "Cloud logs", "source": "Identity provider",
        "body": "user: j.smith\nevent: ConsoleLogin\nlocation_1: Sydney, AU  09:41:02\nlocation_2: Warsaw, PL  09:52:18\n"
                "distance: 6,112 km in 16 min — flagged IMPOSSIBLE_TRAVEL\nsource_ip: 185.220.xx.xx (known exit node range)",
    },
    "iam": {
        "label": "IAM", "source": "Cloud audit trail",
        "body": "event: CreateUser\nprincipal: svc-backup-admin\ncreated_by: j.smith (session token, not console MFA)\n"
                "tags: none\nchange_ticket: none found\naccess_key created: 40 seconds after user creation",
    },
    "github": {
        "label": "GitHub", "source": "acme/infra-scripts",
        "body": "commit a13f9e2 — \"quick backup fix\"\nauthor: j.smith\n\n"
                "+ aws_access_key_id = AKIA...redacted...\n+ aws_secret_access_key = wJal...redacted...\n\n"
                "file committed to a public fork 6 minutes before the IAM policy change.",
    },
    "endpoint": {
        "label": "Endpoint", "source": "EDR agent",
        "body": "host: prod-app-03, prod-app-07\nprocess: powershell.exe -enc <base64>\n"
                "network: outbound connection to 185.220.xx.xx:443\nfiles_modified: 14,203 (extension changed to .locked)\n"
                "ransom_note: README_RECOVER.txt found in 3 directories",
    },
    "siem": {
        "label": "SIEM", "source": "Log pipeline",
        "body": "source: CloudTrail\nevent: StopLogging\nregion: ap-southeast-2\ninitiated_by: svc-backup-admin\n"
                "coverage_gap: 03:14 — 04:52 (98 minutes with no audit trail)",
    },
    "files": {
        "label": "Files", "source": "Storage audit",
        "body": "bucket: acme-customer-records\naction: GetObject x 48,120 (unusual — daily avg is ~600)\n"
                "secondary_event: DeleteObject attempted on backup-snapshots/ (23 objects, partially succeeded)",
    },
}


# Educational context shown in the UI. These descriptions intentionally stay at
# a high level: they explain the mechanism and defensive lesson without giving
# step-by-step instructions for attacking real systems.
TECHNIQUE_LEARNING = {
    "mass_blast": {
        "mitre": "T1566",
        "how": "A broad phishing campaign sends a convincing lure to many recipients. In real incidents, the attacker relies on social engineering and a malicious link, attachment, or service to obtain an initial foothold.",
        "example": "RSA (2011) is a well-known example of targeted phishing being used to compromise an employee and obtain information useful for later attacks.",
        "lesson": "Volume increases the chance of a click, but also creates more opportunities for users and mail security controls to report the campaign.",
        "refs": [
            {"label":"MITRE ATT&CK — Phishing", "url":"https://attack.mitre.org/techniques/T1566/"},
            {"label":"Microsoft — targeted social engineering", "url":"https://www.microsoft.com/en-us/security/blog/2023/08/02/midnight-blizzard-conducts-targeted-social-engineering-over-microsoft-teams/"}
        ]
    },
    "spear_phish": {
        "mitre": "T1566.001 / T1566.002",
        "how": "A targeted lure is tailored to one person or role and attempts to make the recipient trust the message enough to follow a link or open an attachment.",
        "example": "Microsoft has documented targeted social-engineering campaigns in which threat actors used trusted-looking Teams messages to pursue credential theft and MFA approval.",
        "lesson": "Targeted messages are quieter than mass campaigns, so identity controls and user reporting are important alongside email filtering.",
        "refs": [
            {"label":"MITRE ATT&CK — Phishing", "url":"https://attack.mitre.org/techniques/T1566/"},
            {"label":"Microsoft — Midnight Blizzard social engineering", "url":"https://www.microsoft.com/en-us/security/blog/2023/08/02/midnight-blizzard-conducts-targeted-social-engineering-over-microsoft-teams/"}
        ]
    },
    "mfa_fatigue": {
        "mitre": "T1621",
        "how": "After obtaining a valid username and password, an attacker repeatedly causes MFA prompts in the hope that the user eventually approves one or is persuaded by a fake support interaction.",
        "example": "The September 2022 Uber intrusion became a widely cited MFA-fatigue case: a compromised contractor account was used to reach internal systems and cloud resources.",
        "lesson": "Number matching, phishing-resistant authenticators, risk-based access and rapid response to unexpected prompts reduce this risk.",
        "refs": [
            {"label":"MITRE ATT&CK — MFA Request Generation", "url":"https://attack.mitre.org/techniques/T1621/"},
            {"label":"Microsoft — MFA fatigue", "url":"https://www.microsoft.com/en-us/security/blog/2023/05/04/how-microsoft-can-help-you-go-passwordless-this-world-password-day/"}
        ]
    },
    "session_replay": {
        "mitre": "T1539",
        "how": "Instead of repeatedly authenticating, an attacker attempts to reuse an already-issued authentication artifact such as a session token or cookie. This can bypass some interactive MFA checks because the authentication event already happened earlier.",
        "example": "Microsoft's Storm-0558 investigations documented token theft and replay as part of unauthorized cloud email access affecting roughly 25 organizations.",
        "lesson": "Short-lived tokens, token binding where available, strong session monitoring and rapid revocation are key controls.",
        "refs": [
            {"label":"MITRE ATT&CK — Steal Web Session Cookie", "url":"https://attack.mitre.org/techniques/T1539/"},
            {"label":"Microsoft — Storm-0558 analysis", "url":"https://www.microsoft.com/en-us/security/blog/2023/07/14/analysis-of-storm-0558-techniques-for-unauthorized-email-access/"}
        ]
    },
    "direct_login": {
        "mitre": "T1078.004",
        "how": "The attacker uses valid cloud credentials to authenticate from an unusual device, network or geography. The login itself can look legitimate unless context and behavioural signals are checked.",
        "example": "MITRE documents APT5 and other groups using stolen credentials to access Microsoft 365 and other cloud environments.",
        "lesson": "Conditional access, phishing-resistant MFA, device trust and impossible-travel/anomalous-login detections are useful here.",
        "refs": [
            {"label":"MITRE ATT&CK — Cloud Accounts", "url":"https://attack.mitre.org/techniques/T1078/004/"},
            {"label":"MITRE — compromised cloud account detection", "url":"https://attack.mitre.org/detectionstrategies/DET0546/"}
        ]
    },
    "proxy_chain": {
        "mitre": "T1090",
        "how": "Traffic is relayed through intermediary infrastructure so the source seen by the target is different from the attacker's original network. This can complicate attribution, but it does not make the activity automatically benign.",
        "example": "Proxy infrastructure is a recurring feature in nation-state and criminal campaigns documented by ATT&CK; defenders therefore correlate identity, device and behaviour rather than relying on IP reputation alone.",
        "lesson": "Strong identity context and device posture are more durable controls than simple allow/deny lists based on IP address.",
        "refs": [
            {"label":"MITRE ATT&CK — Proxy", "url":"https://attack.mitre.org/techniques/T1090/"},
            {"label":"MITRE — compromised cloud account detection", "url":"https://attack.mitre.org/detectionstrategies/DET0546/"}
        ]
    },
    "console_create": {
        "mitre": "T1098",
        "how": "With sufficient privileges, an attacker creates or changes an identity so access survives beyond the original compromised session. In a cloud environment this may appear as an unexpected user, credential or role change.",
        "example": "MITRE's Account Manipulation technique includes real-world cases where compromised cloud identities were modified to preserve or increase access.",
        "lesson": "Alert on identity creation and privilege changes, require change records, and use least privilege and strong approval controls.",
        "refs": [
            {"label":"MITRE ATT&CK — Account Manipulation", "url":"https://attack.mitre.org/techniques/T1098/"},
            {"label":"AWS — IAM logging with CloudTrail", "url":"https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html"}
        ]
    },
    "api_create": {
        "mitre": "T1098",
        "how": "The same persistence objective can be performed through normal cloud APIs rather than a web console. That makes API telemetry, identity context and change monitoring especially important.",
        "example": "Cloud threat investigations regularly identify unexpected IAM/API changes performed by compromised service or user identities; MITRE maps these behaviours under Account Manipulation.",
        "lesson": "Monitor both console and API activity and compare identity changes against expected automation patterns.",
        "refs": [
            {"label":"MITRE ATT&CK — Account Manipulation", "url":"https://attack.mitre.org/techniques/T1098/"},
            {"label":"AWS — IAM logging with CloudTrail", "url":"https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html"}
        ]
    },
    "attach_admin": {
        "mitre": "T1098.003",
        "how": "An already-privileged identity is used to grant another identity substantially broader permissions. The key defensive signal is the unexpected change in an authorization relationship.",
        "example": "Cloud intrusions frequently abuse over-privileged identities; MITRE tracks additional cloud roles as an account-manipulation technique.",
        "lesson": "Use least privilege, privileged-access workflows, approval controls and alerts for high-risk policy changes.",
        "refs": [
            {"label":"MITRE ATT&CK — Additional Cloud Roles", "url":"https://attack.mitre.org/techniques/T1098/003/"},
            {"label":"AWS — IAM monitoring", "url":"https://docs.aws.amazon.com/IAM/latest/UserGuide/security-logging-and-monitoring.html"}
        ]
    },
    "incremental_grant": {
        "mitre": "T1098.003",
        "how": "Permissions are expanded gradually instead of through one dramatic change. The idea is to make each individual authorization change look less exceptional.",
        "example": "ATT&CK documents additional cloud-role abuse across multiple intrusion sets, showing why defenders should correlate small privilege changes over time.",
        "lesson": "Look for cumulative privilege drift and unusual sequences, not only single large policy changes.",
        "refs": [
            {"label":"MITRE ATT&CK — Additional Cloud Roles", "url":"https://attack.mitre.org/techniques/T1098/003/"},
            {"label":"AWS — IAM monitoring", "url":"https://docs.aws.amazon.com/IAM/latest/UserGuide/security-logging-and-monitoring.html"}
        ]
    },
    "ssh_direct": {
        "mitre": "T1021.004",
        "how": "Valid credentials or keys are used to establish a remote shell on a system that permits SSH. In real environments, unusual source networks, accounts and timing are valuable detection signals.",
        "example": "SSH-based remote access is a long-standing technique documented across ATT&CK intrusion sets and is frequently seen in Linux-focused intrusions.",
        "lesson": "Prefer controlled remote administration paths, short-lived credentials and strong logging over unmanaged long-lived keys.",
        "refs": [
            {"label":"MITRE ATT&CK — SSH", "url":"https://attack.mitre.org/techniques/T1021/004/"},
            {"label":"AWS — Systems Manager", "url":"https://docs.aws.amazon.com/systems-manager/latest/userguide/what-is-systems-manager.html"}
        ]
    },
    "ssm_session": {
        "mitre": "Cloud administration / valid accounts",
        "how": "An attacker who already has suitable cloud permissions can abuse legitimate management tooling to reach compute resources. The important lesson is that legitimate admin channels can still be abused after identity compromise.",
        "example": "Cloud incident investigations repeatedly show adversaries using legitimate cloud management capabilities after compromising privileged identities.",
        "lesson": "Monitor who starts management sessions, from which devices, and whether the session is consistent with the user's normal duties.",
        "refs": [
            {"label":"AWS — Systems Manager", "url":"https://docs.aws.amazon.com/systems-manager/latest/userguide/what-is-systems-manager.html"},
            {"label":"MITRE ATT&CK — Cloud Accounts", "url":"https://attack.mitre.org/techniques/T1078/004/"}
        ]
    },
    "stop_logging": {
        "mitre": "T1562.001",
        "how": "The attacker attempts to reduce defender visibility by disabling or impairing security logging. This is dangerous because it can create a blind spot during the most important part of an incident.",
        "example": "Cloud security guidance specifically calls out protecting CloudTrail from StopLogging/DeleteTrail activity because audit continuity is crucial to investigations.",
        "lesson": "Centralize logs, restrict who can alter them, monitor logging configuration and make log storage difficult for a compromised workload to modify.",
        "refs": [
            {"label":"MITRE ATT&CK — Impair Defenses", "url":"https://attack.mitre.org/techniques/T1562/001/"},
            {"label":"AWS — CloudTrail security best practices", "url":"https://docs.aws.amazon.com/awscloudtrail/latest/userguide/best-practices-security.html"}
        ]
    },
    "selective_exclude": {
        "mitre": "T1562.001",
        "how": "Instead of disabling all telemetry, an attacker attempts to reduce visibility by changing which events are captured or retained. The change can be subtler than a complete logging outage.",
        "example": "Security teams treat unexpected audit-policy changes as high-value signals because attackers can try to shape what investigators can see.",
        "lesson": "Baseline logging configuration and alert when coverage, selectors or retention policies change unexpectedly.",
        "refs": [
            {"label":"MITRE ATT&CK — Impair Defenses", "url":"https://attack.mitre.org/techniques/T1562/001/"},
            {"label":"AWS — CloudTrail security best practices", "url":"https://docs.aws.amazon.com/awscloudtrail/latest/userguide/best-practices-security.html"}
        ]
    },
    "bulk_export": {
        "mitre": "T1530",
        "how": "The attacker accesses a large amount of data from cloud storage after gaining appropriate credentials or permissions. The detection opportunity is often a sharp deviation from normal access volume or scope.",
        "example": "The 2019 Capital One breach involved cloud-hosted data and credentials that enabled unauthorized access to large amounts of customer information.",
        "lesson": "Least privilege, object-level logging, anomaly detection and egress controls can make bulk collection easier to spot and contain.",
        "refs": [
            {"label":"MITRE ATT&CK — Data from Cloud Storage", "url":"https://attack.mitre.org/techniques/T1530/"},
            {"label":"AWS — CloudTrail security best practices", "url":"https://docs.aws.amazon.com/awscloudtrail/latest/userguide/best-practices-security.html"}
        ]
    },
    "throttled_pull": {
        "mitre": "T1530",
        "how": "The collection is spread out over time so the volume is closer to normal user behaviour. Defenders therefore need behavioural baselines and identity context, not just large-volume thresholds.",
        "example": "Cloud investigations increasingly look for unusual combinations of identity, resource and access pattern rather than relying only on a single traffic spike.",
        "lesson": "Detect unusual resource scope and access sequences even when the absolute data volume is modest.",
        "refs": [
            {"label":"MITRE ATT&CK — Data from Cloud Storage", "url":"https://attack.mitre.org/techniques/T1530/"},
            {"label":"AWS — CloudTrail security best practices", "url":"https://docs.aws.amazon.com/awscloudtrail/latest/userguide/best-practices-security.html"}
        ]
    },
    "delete_all": {
        "mitre": "T1490",
        "how": "The attacker attempts to remove recovery material such as snapshots or backups so the victim has fewer options for restoration after impact.",
        "example": "Modern ransomware campaigns commonly attempt to disable or delete backups before or during encryption; CISA repeatedly highlights resilient, segregated backups as a critical defence.",
        "lesson": "Protect backups with separate credentials, immutability and isolation so a compromised production identity cannot destroy recovery data.",
        "refs": [
            {"label":"MITRE ATT&CK — Inhibit System Recovery", "url":"https://attack.mitre.org/techniques/T1490/"},
            {"label":"CISA — StopRansomware", "url":"https://www.cisa.gov/stopransomware"}
        ]
    },
    "delete_staggered": {
        "mitre": "T1490",
        "how": "Recovery resources are changed or removed gradually rather than all at once. The goal is to avoid a single obvious burst of destructive activity.",
        "example": "Ransomware operators have repeatedly targeted backup and recovery infrastructure because resilient backups can defeat the impact stage.",
        "lesson": "Alert on unexpected backup-policy changes and deletion activity, and require stronger controls than ordinary production identities.",
        "refs": [
            {"label":"MITRE ATT&CK — Inhibit System Recovery", "url":"https://attack.mitre.org/techniques/T1490/"},
            {"label":"CISA — StopRansomware", "url":"https://www.cisa.gov/stopransomware"}
        ]
    },
    "mass_encrypt": {
        "mitre": "T1486",
        "how": "Malware or an attacker-controlled process encrypts many files or shares so legitimate users lose availability and the attacker can demand payment or otherwise disrupt operations.",
        "example": "The 2021 Colonial Pipeline ransomware incident forced the company to shut down pipeline operations for nearly a week while responding to the intrusion.",
        "lesson": "EDR detections, network segmentation, protected backups and rehearsed isolation procedures are important before mass encryption spreads.",
        "refs": [
            {"label":"MITRE ATT&CK — Data Encrypted for Impact", "url":"https://attack.mitre.org/techniques/T1486/"},
            {"label":"CISA — ransomware response webinar", "url":"https://www.youtube.com/live/8ElqWPpFw8I"}
        ]
    },
    "phased_encrypt": {
        "mitre": "T1486",
        "how": "Encryption is spread across time or selected systems rather than occurring as one obvious burst. This is intended to make the activity harder to notice immediately.",
        "example": "Ransomware operators have increasingly combined stealthy preparation with later disruptive encryption, which is why defenders should monitor precursor activity as well as the final impact.",
        "lesson": "Hunt for suspicious access, credential abuse, backup tampering and unusual process behaviour before encryption begins.",
        "refs": [
            {"label":"MITRE ATT&CK — Data Encrypted for Impact", "url":"https://attack.mitre.org/techniques/T1486/"},
            {"label":"CISA — ransomware response webinar", "url":"https://www.youtube.com/live/8ElqWPpFw8I"}
        ]
    },
}

BLUE_ACTION_LEARNING = {
    "disable_account": {"what":"Immediately prevents the affected identity from authenticating or continuing normal access.","when":"Use when an account is strongly suspected of compromise, especially before the attacker can create persistence or move laterally.","example":"Okta's 2022 investigation describes suspending the affected support account and terminating active sessions as an early containment step.","refs":[{"label":"Okta incident timeline","url":"https://www.okta.com/en-gb/blog/company-and-culture/oktas-investigation-of-the-january-2022-compromise/"}]},
    "rotate_creds": {"what":"Replaces potentially exposed passwords, keys or tokens so stolen credentials become less useful.","when":"Use after credential exposure is suspected, ideally alongside session revocation and review of where the credential was used.","example":"Credential rotation and revocation are standard containment measures after identity compromise; Colonial Pipeline disabled the affected legacy VPN profile during remediation.","refs":[{"label":"MITRE — Cloud Accounts mitigations","url":"https://attack.mitre.org/techniques/T1078/004/"}]},
    "isolate_endpoint": {"what":"Cuts a suspicious endpoint off from normal network communication while leaving it available for investigation.","when":"Use when EDR or other evidence suggests malware, credential theft or active lateral movement.","example":"During major ransomware incidents, responders commonly isolate affected systems to stop spread while forensic teams investigate.","refs":[{"label":"CISA — StopRansomware","url":"https://www.cisa.gov/stopransomware"}]},
    "block_ip": {"what":"Adds a network control that rejects traffic from a known malicious source address or range.","when":"Useful when the source is confidently malicious, but avoid treating IP blocking as a complete identity control because attackers can change infrastructure.","example":"Okta shared suspicious IP indicators with the affected service provider during its 2022 investigation to support containment and scoping.","refs":[{"label":"Okta incident timeline","url":"https://www.okta.com/en-gb/blog/company-and-culture/oktas-investigation-of-the-january-2022-compromise/"}]},
    "disable_vpn": {"what":"Removes a remote-access path that may be abused by compromised credentials.","when":"Use when a VPN account, profile or gateway is the suspected entry path and continued remote access is unsafe.","example":"Colonial Pipeline disabled the legacy VPN profile involved in the 2021 ransomware intrusion as part of remediation.","refs":[{"label":"U.S. Congress — Colonial Pipeline hearing","url":"https://www.congress.gov/event/117th-congress/house-event/LC66855/text"}]},
    "preserve_evidence": {"what":"Protects logs, volatile information and relevant system state so investigators can reconstruct what happened.","when":"Do this early and carefully; containment should not unnecessarily destroy the evidence needed to understand scope and root cause.","example":"AWS recommends durable, centralized CloudTrail logging because validated logs are valuable during forensic investigations.","refs":[{"label":"AWS — CloudTrail security best practices","url":"https://docs.aws.amazon.com/awscloudtrail/latest/userguide/best-practices-security.html"}]},
    "restore_backup": {"what":"Uses a known-good recovery copy to restore availability after destructive activity, once the environment is safe enough to recover.","when":"Use after containment and validation; restoring too early can reintroduce an attacker or corrupted state.","example":"CISA's ransomware guidance emphasizes resilient backups and recovery planning because reliable restoration reduces the leverage of ransomware.","refs":[{"label":"CISA — StopRansomware","url":"https://www.cisa.gov/stopransomware"}]},
    "notify_legal": {"what":"Brings legal/privacy/compliance stakeholders into the response so notification, evidence and regulatory obligations are handled correctly.","when":"Escalate when the incident may involve personal data, contractual obligations, regulated systems or material business impact.","example":"Large breach responses routinely involve legal and privacy teams to coordinate notifications and preserve privileged investigation work.","refs":[{"label":"CISA — Incident Response Planning","url":"https://www.cisa.gov/resources-tools/resources/incident-response-plan-basics"}]},
    "notify_ceo": {"what":"Escalates the incident to executive leadership so business decisions, communications and risk acceptance happen at the right level.","when":"Use when the incident is material, operationally disruptive, safety-relevant or likely to require major business decisions.","example":"The Colonial Pipeline response required executive-level decisions about operational shutdown, recovery and external coordination.","refs":[{"label":"U.S. Congress — Colonial Pipeline hearing","url":"https://www.congress.gov/event/117th-congress/house-event/LC66855/text"}]},
}

BLUE_ACTIONS = [
    {"id": "disable_account", "label": "Disable account", "sec": 15, "cont": -5},
    {"id": "rotate_creds", "label": "Rotate credentials", "sec": 20, "cont": -10},
    {"id": "isolate_endpoint", "label": "Isolate endpoint", "sec": 15, "cont": -15},
    {"id": "block_ip", "label": "Block source IP", "sec": 10, "cont": 0},
    {"id": "disable_vpn", "label": "Disable VPN access", "sec": 20, "cont": -30},
    {"id": "preserve_evidence", "label": "Preserve evidence", "sec": 10, "cont": 0},
    {"id": "restore_backup", "label": "Restore from backup", "sec": 25, "cont": -10},
    {"id": "notify_legal", "label": "Notify legal", "sec": 5, "cont": -5},
    {"id": "notify_ceo", "label": "Notify executive team", "sec": 5, "cont": -5},
]

BLUE_ACTIONS_BY_ID = {a["id"]: a for a in BLUE_ACTIONS}
