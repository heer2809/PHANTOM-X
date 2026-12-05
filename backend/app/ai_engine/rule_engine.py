import re
from typing import Dict, Any, List

def evaluate_rules(
    service_name: str,
    event_type: str,
    payload: str = "",
    command: str = "",
    recent_events_count: int = 1,
    unique_ports_count: int = 1,
    is_auth_failure: bool = False
) -> Dict[str, Any]:
    triggered_rules = []
    rule_score = 0
    reasons = []

    # 1. SSH Brute-Force Rule
    if ("ssh" in service_name.lower() or "telnet" in service_name.lower()) and is_auth_failure:
        if recent_events_count >= 5:
            rule_score += 40
            triggered_rules.append("RULE_BRUTE_FORCE_HIGH")
            reasons.append(f"Brute-Force Rule: Detected rapid authentication failures ({recent_events_count} attempts)")
        elif recent_events_count >= 2:
            rule_score += 25
            triggered_rules.append("RULE_BRUTE_FORCE_BURST")
            reasons.append(f"Credential Guessing: Sequential failed logins ({recent_events_count} attempts)")

    # 2. Port Scanning Rule
    if unique_ports_count >= 3 or recent_events_count >= 10 and "scan" in event_type.lower():
        rule_score += 35
        triggered_rules.append("RULE_PORT_SCAN_RECON")
        reasons.append(f"Port Scanning Rule: Multi-port or rapid connection sweep detected ({unique_ports_count} distinct ports)")

    # 3. HTTP Probing Rules
    if "http" in service_name.lower() or "web" in service_name.lower() or event_type == "HTTP_PROBE":
        combined_http = f"{payload} {command}".lower()
        if any(pt in combined_http for pt in ["../", "..%2f", "/etc/passwd", "win.ini", "boot.ini"]):
            rule_score += 35
            triggered_rules.append("RULE_HTTP_PATH_TRAVERSAL")
            reasons.append("HTTP Path Traversal / LFI: Directory climbing string detected")

        if any(sqli in combined_http for sqli in ["union select", "' or 1=1", "--", "information_schema", "sleep("]):
            rule_score += 35
            triggered_rules.append("RULE_HTTP_SQL_INJECTION")
            reasons.append("SQL Injection Rule: Discovered SQL injection probe in HTTP parameters")

        if any(tool in combined_http for tool in ["nikto", "sqlmap", "dirbuster", "gobuster", "nmap", "wpscan"]):
            rule_score += 20
            triggered_rules.append("RULE_HTTP_SCANNER_USER_AGENT")
            reasons.append("Automated Reconnaissance Tool: Scanner user-agent signature identified")

        if any(cmd in combined_http for cmd in [";", "|", "$(", "`", "whoami", "/bin/sh"]):
            rule_score += 35
            triggered_rules.append("RULE_HTTP_COMMAND_INJECTION")
            reasons.append("HTTP Remote Command Injection: Shell metacharacters in HTTP payload")

    # 4. IoT MQTT Rules
    if "iot" in service_name.lower() or "mqtt" in service_name.lower() or event_type in ["MQTT_PUB", "MQTT_SUB"]:
        combined_mqtt = f"{payload}".lower()
        if "#" in combined_mqtt or "+/+" in combined_mqtt:
            rule_score += 30
            triggered_rules.append("RULE_MQTT_WILDCARD_ENUM")
            reasons.append("IoT Exploitation: Wildcard topic subscription detected (topic enumeration)")
        if any(kw in combined_mqtt for kw in ["actuator", "firmware", "reboot", "factory_reset", "set_state"]):
            rule_score += 35
            triggered_rules.append("RULE_MQTT_UNAUTHORIZED_CONTROL")
            reasons.append("IoT Actuator Tampering: Attempt to publish unauthorized device control commands")

    # 5. Database Honeypot Rules
    if "db" in service_name.lower() or "database" in service_name.lower() or event_type in ["DB_QUERY", "DB_AUTH"]:
        combined_db = f"{payload} {command}".lower()
        if any(db_kw in combined_db for db_kw in ["show databases", "information_schema", "mysql.user", "pg_catalog", "xp_cmdshell"]):
            rule_score += 35
            triggered_rules.append("RULE_DB_SCHEMA_ENUMERATION")
            reasons.append("Database Enumeration: Probing system tables and internal schemas")
        if is_auth_failure:
            rule_score += 25
            triggered_rules.append("RULE_DB_UNAUTHORIZED_LOGIN")
            reasons.append("Unauthorized Database Authentication Attempt")

    return {
        "triggered_rules": triggered_rules,
        "rule_score": min(50, rule_score),
        "reasons": reasons
    }
