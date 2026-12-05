import re
from typing import Dict, Any, List

SUSPICIOUS_PATTERNS = {
    "Reconnaissance": [
        (r"\b(whoami|id|uname\s+-a|hostname|ifconfig|ip\s+addr|arp\s+-a)\b", 15, "System & Network Identification"),
        (r"\b(netstat|ss\s+-tuln|lsof|ps\s+aux|top|w|uptime)\b", 15, "Process & Socket Enumeration"),
        (r"\b(cat\s+/etc/passwd|cat\s+/etc/os-release|cat\s+/proc/cpuinfo)\b", 20, "System Profile Discovery"),
        (r"\b(env|printenv|set)\b", 15, "Environment Variable Enumeration")
    ],
    "Privilege Escalation": [
        (r"\b(sudo\s+-l|sudo\s+su|su\s+-|pkexec|doas)\b", 35, "Superuser Privilege Elevation Attempt"),
        (r"\b(find\s+/.*-perm\s+-[0-9]{3,4}|chmod\s+\+s)\b", 40, "SUID / SGID Binary Discovery"),
        (r"\b(cat\s+/etc/shadow|cat\s+/etc/sudoers)\b", 45, "Sensitive Privilege Hash Inspection")
    ],
    "Defense Evasion & Persistence": [
        (r"\b(rm\s+-rf\s+/var/log|history\s+-c|echo\s+['\"]['\"]\s*>\s*~/.bash_history)\b", 45, "Log Tampering / History Wiping"),
        (r"\b(crontab\s+-e|crontab\s+-l|/etc/cron.*)\b", 30, "Persistence via Scheduled Tasks"),
        (r"\b(useradd|adduser|chpasswd)\b", 40, "Rogue User Account Creation")
    ],
    "Lateral Movement & Exfiltration": [
        (r"\b(curl\s+.*|wget\s+.*|tftp|ftp\s+.*)\b", 35, "External Tool / Stager Downloading"),
        (r"\b(nc\s+.*|ncat\s+.*|netcat\s+.*)\b", 40, "Network Pipe / Relay Spawn"),
        (r"\b(base64\s+-d|xxd|openssl\s+enc)\b", 25, "Payload Decoding / Obfuscation Extraction")
    ],
    "Interactive Shell & Payloads": [
        (r"\b(bash\s+-i|sh\s+-i|/bin/sh|/bin/bash)\b", 45, "Reverse / Interactive Shell Invocation"),
        (r"\b(python[0-9]?\s+-c|perl\s+-e|ruby\s+-e|php\s+-r)\b", 40, "Interpreter Code Injection"),
        (r"\b(chmod\s+\+x|chmod\s+777|chmod\s+755)\b", 25, "Executable Permission Grant")
    ],
    "Destructive Actions": [
        (r"\b(rm\s+-rf\s+/\b|mkfs|dd\s+if=/dev/zero)\b", 50, "File System Destruction"),
        (r"\b(:(){ :|:& };:)\b", 50, "Fork Bomb Denial of Service")
    ]
}

def analyze_command(command: str) -> Dict[str, Any]:
    if not command or not command.strip():
        return {
            "has_suspicious_patterns": False,
            "threat_points": 0,
            "detected_categories": [],
            "reasons": [],
            "risk_level": "None"
        }

    cmd = command.strip()
    detected_categories = set()
    reasons = []
    total_points = 0

    for category, pattern_list in SUSPICIOUS_PATTERNS.items():
        for regex_pat, points, description in pattern_list:
            if re.search(regex_pat, cmd, re.IGNORECASE):
                detected_categories.add(category)
                reasons.append(f"{category}: {description} (Pattern: '{regex_pat}')")
                total_points += points

    # Shell chaining checks
    chaining_tokens = [";", "&&", "||", "|", "`", "$("]
    chaining_count = sum(cmd.count(token) for token in chaining_tokens)
    if chaining_count > 0:
        total_points += min(20, chaining_count * 5)
        reasons.append(f"Command Chaining: Detected {chaining_count} command separator/pipe operators")

    risk_level = "None"
    if total_points >= 40:
        risk_level = "Critical"
    elif total_points >= 25:
        risk_level = "High"
    elif total_points >= 15:
        risk_level = "Medium"
    elif total_points > 0:
        risk_level = "Low"

    return {
        "has_suspicious_patterns": len(detected_categories) > 0,
        "threat_points": min(50, total_points),
        "detected_categories": list(detected_categories),
        "reasons": reasons,
        "risk_level": risk_level,
        "chaining_count": chaining_count
    }
