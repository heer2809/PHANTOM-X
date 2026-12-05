from datetime import datetime
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field

class HoneypotServiceOut(BaseModel):
    id: int
    name: str
    service_type: str
    port: int
    status: str
    threat_level: str
    interaction_count: int
    last_interaction: Optional[str] = None
    deception_profile: str
    description: Optional[str] = None
    created_at: Optional[str] = None
    updated_at: Optional[str] = None

class HoneypotControlReq(BaseModel):
    action: str = Field(..., description="start, stop, or restart")

class AttackEventOut(BaseModel):
    id: int
    timestamp: str
    source_ip: str
    source_port: Optional[int] = None
    destination_port: int
    protocol: str
    service_name: str
    event_type: str
    requested_username: Optional[str] = None
    password_hash: Optional[str] = None
    raw_payload: Optional[str] = None
    command_executed: Optional[str] = None
    category: str
    severity: str
    threat_score: float
    detection_method: str
    detection_reasons: List[str]
    is_anomaly: bool
    anomaly_score: float
    is_simulated: bool
    session_id: Optional[str] = None

class AttackerProfileOut(BaseModel):
    id: int
    ip_address: str
    country: str
    country_code: str
    city: str
    first_seen: str
    last_seen: str
    total_events: int
    total_sessions: int
    targeted_services: List[str]
    primary_category: str
    attempted_usernames: List[str]
    suspicious_commands: List[str]
    threat_score: float
    risk_level: str
    behavior_summary: Optional[str] = None

class ThreatAlertOut(BaseModel):
    id: int
    timestamp: str
    title: str
    category: str
    severity: str
    threat_score: float
    source_ip: str
    service_name: str
    description: str
    recommendation: str
    is_resolved: bool

class DeceptionProfileOut(BaseModel):
    id: int
    service_name: str
    profile_level: str
    active: bool
    exposed_routes: List[str]
    emulated_os: str
    device_identities: Dict[str, Any]
    fake_tokens_enabled: bool
    delay_ms: int
    updated_at: Optional[str] = None

class DeceptionProfileUpdate(BaseModel):
    profile_level: str
    delay_ms: Optional[int] = 100
    fake_tokens_enabled: Optional[bool] = True

class SimulationTriggerReq(BaseModel):
    scenario: str = Field(..., description="ssh_bruteforce, port_scan, http_probe, iot_mqtt, shell_command, db_probe")
    intensity: Optional[str] = Field("medium", description="low, medium, high")
    source_ip: Optional[str] = None

class SimulationHistoryOut(BaseModel):
    id: int
    scenario_name: str
    target_service: str
    timestamp: str
    status: str
    events_generated: int
    summary: Optional[str] = None

class DashboardStats(BaseModel):
    total_attacks: int
    unique_attackers: int
    active_honeypots: int
    critical_alerts: int
    high_alerts: int
    medium_alerts: int
    low_alerts: int
    suspicious_commands_count: int
    attack_categories: Dict[str, int]
    service_distribution: Dict[str, int]
    recent_events: List[AttackEventOut]
    timeline_activity: List[Dict[str, Any]]
