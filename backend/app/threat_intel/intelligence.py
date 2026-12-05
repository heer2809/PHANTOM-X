import json
from collections import Counter
from datetime import datetime, timedelta
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from sqlalchemy import func

from app.models import AttackEvent, AttackerProfile, ThreatAlert, HoneypotService

MITRE_ATTACK_MAPPING = {
    "SSH Brute-Force": {
        "technique_id": "T1110.001",
        "technique_name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "mitre_url": "https://attack.mitre.org/techniques/T1110/001/",
        "defense": "Implement Fail2ban, enforce SSH key pair authentication, rate-limit TCP port 22, disable root remote login."
    },
    "Port Scanning": {
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
        "tactic": "Discovery",
        "mitre_url": "https://attack.mitre.org/techniques/T1046/",
        "defense": "Deploy stateful perimeter firewall rules, implement port knocking, drop unsolicited SYN packets with iptables."
    },
    "Credential Guessing": {
        "technique_id": "T1110.003",
        "technique_name": "Brute Force: Password Spraying",
        "tactic": "Credential Access",
        "mitre_url": "https://attack.mitre.org/techniques/T1110/003/",
        "defense": "Deploy MFA across all administrative portals, enforce account lockout after 5 consecutive failed attempts."
    },
    "Suspicious Shell Command": {
        "technique_id": "T1059.004",
        "technique_name": "Command and Scripting Interpreter: Unix Shell",
        "tactic": "Execution",
        "mitre_url": "https://attack.mitre.org/techniques/T1059/004/",
        "defense": "Enable process auditing with auditd/sysmon, restrict shell capabilities with AppArmor, employ container isolation."
    },
    "HTTP Probing": {
        "technique_id": "T1190",
        "technique_name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "mitre_url": "https://attack.mitre.org/techniques/T1190/",
        "defense": "Deploy Web Application Firewall (ModSecurity/Cloudflare), sanitize input parameters, eliminate directory traversal."
    },
    "IoT Unauthorized Access": {
        "technique_id": "T1078.001",
        "technique_name": "Valid Accounts: Default Accounts / Insecure IoT Protocol",
        "tactic": "Initial Access & Persistence",
        "mitre_url": "https://attack.mitre.org/techniques/T1078/001/",
        "defense": "Enforce mTLS for MQTT brokers, segregate IoT devices into isolated VLANs with no access to corporate networks."
    },
    "Database Enumeration": {
        "technique_id": "T1082",
        "technique_name": "System Information Discovery: Database Enumeration",
        "tactic": "Discovery",
        "mitre_url": "https://attack.mitre.org/techniques/T1082/",
        "defense": "Restrict database ports (3306/5432) to localhost/VPN, revoke GRANT privileges from application users, encrypt data at rest."
    },
    "Anomalous Behavior": {
        "technique_id": "T1071",
        "technique_name": "Standard Application Layer Protocol Anomaly",
        "tactic": "Command and Control",
        "mitre_url": "https://attack.mitre.org/techniques/T1071/",
        "defense": "Analyze traffic baselines with behavioral IDS/NDR, inspect anomalous payload sizes and connection frequencies."
    }
}

class ThreatIntelligenceAggregator:
    def get_summary(self, db: Session) -> Dict[str, Any]:
        # 1. Total events and breakdown
        total_events = db.query(AttackEvent).count()
        
        # Category breakdown
        cat_counts = db.query(AttackEvent.category, func.count(AttackEvent.id)).group_by(AttackEvent.category).all()
        categories_dict = {cat: count for cat, count in cat_counts}

        # Service breakdown
        svc_counts = db.query(AttackEvent.service_name, func.count(AttackEvent.id)).group_by(AttackEvent.service_name).all()
        services_dict = {svc: count for svc, count in svc_counts}

        # Severity counts
        sev_counts = db.query(AttackEvent.severity, func.count(AttackEvent.id)).group_by(AttackEvent.severity).all()
        severity_dict = {sev: count for sev, count in sev_counts}

        # Top Attacker IPs
        top_ips = db.query(
            AttackEvent.source_ip,
            func.count(AttackEvent.id).label("count"),
            func.max(AttackEvent.threat_score).label("max_threat")
        ).group_by(AttackEvent.source_ip).order_by(func.count(AttackEvent.id).desc()).limit(8).all()
        
        repeated_attackers = [
            {"ip": row[0], "event_count": row[1], "max_threat_score": row[2]} for row in top_ips
        ]

        # Top suspicious commands executed
        cmd_events = db.query(AttackEvent.command_executed).filter(
            AttackEvent.command_executed.isnot(None),
            AttackEvent.command_executed != ""
        ).all()
        cmd_counter = Counter(cmd[0].strip() for cmd in cmd_events if cmd[0])
        top_commands = [{"command": cmd, "count": count} for cmd, count in cmd_counter.most_common(8)]

        # Detected anomalies count
        anomalies_count = db.query(AttackEvent).filter(AttackEvent.is_anomaly == True).count()

        # MITRE ATT&CK Mapping
        mitre_list = []
        for cat, count in categories_dict.items():
            mapping = MITRE_ATTACK_MAPPING.get(cat, {
                "technique_id": "T1000",
                "technique_name": "Generic Attack Vector",
                "tactic": "Threat Vector",
                "mitre_url": "https://attack.mitre.org/",
                "defense": "Apply defense-in-depth principles, principle of least privilege, and continuous logging."
            })
            mitre_list.append({
                "category": cat,
                "event_count": count,
                "technique_id": mapping["technique_id"],
                "technique_name": mapping["technique_name"],
                "tactic": mapping["tactic"],
                "defense_action": mapping["defense"],
                "mitre_url": mapping["mitre_url"]
            })

        # Highest risk recent alerts
        high_risk_alerts = db.query(ThreatAlert).filter(
            ThreatAlert.severity.in_(["High", "Critical"])
        ).order_by(ThreatAlert.timestamp.desc()).limit(6).all()

        return {
            "total_events": total_events,
            "anomalies_detected": anomalies_count,
            "category_distribution": categories_dict,
            "service_distribution": services_dict,
            "severity_distribution": severity_dict,
            "repeated_attackers": repeated_attackers,
            "top_suspicious_commands": top_commands,
            "mitre_attack_mappings": mitre_list,
            "highest_risk_alerts": [a.to_dict() for a in high_risk_alerts],
            "recommended_defensive_posture": self._generate_strategic_posture(severity_dict, anomalies_count)
        }

    def _generate_strategic_posture(self, severity_dict: Dict[str, int], anomalies_count: int) -> str:
        critical_count = severity_dict.get("Critical", 0)
        high_count = severity_dict.get("High", 0)

        if critical_count > 0:
            return "CONDITION RED: Active critical exploitation attempts detected. Immediate perimeter IP ban and containment of simulated target profiles recommended."
        elif high_count > 2:
            return "CONDITION ORANGE: Elevated threat levels observed. Advanced deception honeytokens deployed to track lateral traversal."
        elif anomalies_count > 0:
            return "CONDITION YELLOW: Statistical anomalies identified in network traffic patterns. Continuous AI Isolation Forest inspection active."
        return "CONDITION GREEN: Deception baseline normal. Honeypot decoy services monitoring for reconnaissance probes."

threat_intel = ThreatIntelligenceAggregator()
