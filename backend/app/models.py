from datetime import datetime
import json
from sqlalchemy import (
    Column, Integer, String, Float, Boolean, DateTime, Text, ForeignKey, Index
)
from sqlalchemy.orm import relationship
from app.database import Base

class HoneypotService(Base):
    __tablename__ = "honeypot_services"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), unique=True, nullable=False)
    service_type = Column(String(50), nullable=False)  # ssh, telnet, http, iot_mqtt, db
    port = Column(Integer, nullable=False)
    status = Column(String(30), default="stopped")     # running, stopped, error
    threat_level = Column(String(30), default="Low")   # Low, Medium, High, Critical
    interaction_count = Column(Integer, default=0)
    last_interaction = Column(DateTime, nullable=True)
    deception_profile = Column(String(50), default="Basic") # Basic, Intermediate, Advanced
    description = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "service_type": self.service_type,
            "port": self.port,
            "status": self.status,
            "threat_level": self.threat_level,
            "interaction_count": self.interaction_count,
            "last_interaction": self.last_interaction.isoformat() if self.last_interaction else None,
            "deception_profile": self.deception_profile,
            "description": self.description,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }

class AttackEvent(Base):
    __tablename__ = "attack_events"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    source_ip = Column(String(64), index=True, nullable=False)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=False)
    protocol = Column(String(20), nullable=False)
    service_name = Column(String(100), index=True, nullable=False)
    event_type = Column(String(50), index=True, nullable=False)  # AUTH_FAILED, SHELL_COMMAND, HTTP_PROBE, etc.
    
    # Safe credentials capture
    requested_username = Column(String(100), nullable=True)
    password_hash = Column(String(128), nullable=True)  # SHA-256 or masked
    
    raw_payload = Column(Text, nullable=True)
    command_executed = Column(Text, nullable=True)
    
    # Detection & AI Scoring
    category = Column(String(100), index=True, nullable=False)
    severity = Column(String(20), index=True, default="Low")     # Low, Medium, High, Critical
    threat_score = Column(Float, default=0.0)
    detection_method = Column(String(50), default="Rule-Based")
    detection_reasons = Column(Text, default="[]")               # JSON list
    
    is_anomaly = Column(Boolean, default=False)
    anomaly_score = Column(Float, default=0.0)
    is_simulated = Column(Boolean, default=True)
    session_id = Column(String(64), index=True, nullable=True)

    __table_args__ = (
        Index("idx_events_ip_timestamp", "source_ip", "timestamp"),
        Index("idx_events_service_severity", "service_name", "severity"),
    )

    def to_dict(self):
        reasons = []
        try:
            reasons = json.loads(self.detection_reasons) if self.detection_reasons else []
        except Exception:
            reasons = [self.detection_reasons] if self.detection_reasons else []

        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "source_ip": self.source_ip,
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "protocol": self.protocol,
            "service_name": self.service_name,
            "event_type": self.event_type,
            "requested_username": self.requested_username,
            "password_hash": self.password_hash,
            "raw_payload": self.raw_payload,
            "command_executed": self.command_executed,
            "category": self.category,
            "severity": self.severity,
            "threat_score": self.threat_score,
            "detection_method": self.detection_method,
            "detection_reasons": reasons,
            "is_anomaly": self.is_anomaly,
            "anomaly_score": self.anomaly_score,
            "is_simulated": self.is_simulated,
            "session_id": self.session_id,
        }

class AttackerProfile(Base):
    __tablename__ = "attacker_profiles"

    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String(64), unique=True, index=True, nullable=False)
    country = Column(String(100), default="Internal/Simulated")
    country_code = Column(String(10), default="SIM")
    city = Column(String(100), default="Lab Network")
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)
    total_events = Column(Integer, default=0)
    total_sessions = Column(Integer, default=1)
    targeted_services = Column(Text, default="[]")              # JSON array
    primary_category = Column(String(100), default="Reconnaissance")
    attempted_usernames = Column(Text, default="[]")            # JSON array
    suspicious_commands = Column(Text, default="[]")            # JSON array
    threat_score = Column(Float, default=0.0)
    risk_level = Column(String(20), default="Low")              # Low, Medium, High, Critical
    behavior_summary = Column(Text, nullable=True)

    def to_dict(self):
        def parse_json(val):
            try:
                return json.loads(val) if val else []
            except Exception:
                return []

        return {
            "id": self.id,
            "ip_address": self.ip_address,
            "country": self.country,
            "country_code": self.country_code,
            "city": self.city,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "total_events": self.total_events,
            "total_sessions": self.total_sessions,
            "targeted_services": parse_json(self.targeted_services),
            "primary_category": self.primary_category,
            "attempted_usernames": parse_json(self.attempted_usernames),
            "suspicious_commands": parse_json(self.suspicious_commands),
            "threat_score": self.threat_score,
            "risk_level": self.risk_level,
            "behavior_summary": self.behavior_summary,
        }

class AttackSession(Base):
    __tablename__ = "attack_sessions"

    id = Column(String(64), primary_key=True, index=True)
    source_ip = Column(String(64), index=True, nullable=False)
    service_name = Column(String(100), nullable=False)
    start_time = Column(DateTime, default=datetime.utcnow)
    end_time = Column(DateTime, default=datetime.utcnow)
    event_count = Column(Integer, default=1)
    max_threat_score = Column(Float, default=0.0)
    status = Column(String(30), default="active") # active, closed

    def to_dict(self):
        return {
            "id": self.id,
            "source_ip": self.source_ip,
            "service_name": self.service_name,
            "start_time": self.start_time.isoformat() if self.start_time else None,
            "end_time": self.end_time.isoformat() if self.end_time else None,
            "event_count": self.event_count,
            "max_threat_score": self.max_threat_score,
            "status": self.status,
        }

class ThreatAlert(Base):
    __tablename__ = "threat_alerts"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    title = Column(String(200), nullable=False)
    category = Column(String(100), nullable=False)
    severity = Column(String(20), nullable=False) # Low, Medium, High, Critical
    threat_score = Column(Float, default=0.0)
    source_ip = Column(String(64), nullable=False)
    service_name = Column(String(100), nullable=False)
    description = Column(Text, nullable=False)
    recommendation = Column(Text, nullable=False)
    is_resolved = Column(Boolean, default=False)

    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "threat_score": self.threat_score,
            "source_ip": self.source_ip,
            "service_name": self.service_name,
            "description": self.description,
            "recommendation": self.recommendation,
            "is_resolved": self.is_resolved,
        }

class DeceptionProfile(Base):
    __tablename__ = "deception_profiles"

    id = Column(Integer, primary_key=True, index=True)
    service_name = Column(String(100), unique=True, nullable=False)
    profile_level = Column(String(50), default="Basic") # Basic, Intermediate, Advanced
    active = Column(Boolean, default=True)
    exposed_routes = Column(Text, default="[]")         # JSON list of routes or services
    emulated_os = Column(String(100), default="Ubuntu 22.04 LTS (Kernel 5.15.0)")
    device_identities = Column(Text, default="{}")      # JSON object of fake IoT metadata
    fake_tokens_enabled = Column(Boolean, default=True)
    delay_ms = Column(Integer, default=100)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    def to_dict(self):
        def parse_json(val, default):
            try:
                return json.loads(val) if val else default
            except Exception:
                return default

        return {
            "id": self.id,
            "service_name": self.service_name,
            "profile_level": self.profile_level,
            "active": self.active,
            "exposed_routes": parse_json(self.exposed_routes, []),
            "emulated_os": self.emulated_os,
            "device_identities": parse_json(self.device_identities, {}),
            "fake_tokens_enabled": self.fake_tokens_enabled,
            "delay_ms": self.delay_ms,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }

class SimulationHistory(Base):
    __tablename__ = "simulation_history"

    id = Column(Integer, primary_key=True, index=True)
    scenario_name = Column(String(100), nullable=False)
    target_service = Column(String(100), nullable=False)
    timestamp = Column(DateTime, default=datetime.utcnow)
    status = Column(String(30), default="completed")
    events_generated = Column(Integer, default=0)
    summary = Column(Text, nullable=True)

    def to_dict(self):
        return {
            "id": self.id,
            "scenario_name": self.scenario_name,
            "target_service": self.target_service,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "status": self.status,
            "events_generated": self.events_generated,
            "summary": self.summary,
        }

class SystemLog(Base):
    __tablename__ = "system_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    level = Column(String(20), default="INFO")
    source = Column(String(100), default="System")
    message = Column(Text, nullable=False)

    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "level": self.level,
            "source": self.source,
            "message": self.message,
        }
