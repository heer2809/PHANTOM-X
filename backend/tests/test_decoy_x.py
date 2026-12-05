import pytest
import os
from fastapi.testclient import TestClient
from app.main import app
from app.database import Base, engine, SessionLocal
from app.models import HoneypotService, AttackEvent, DeceptionProfile
from app.ai_engine.detector import threat_detector
from app.ai_engine.command_analyzer import analyze_command
from app.honeypots.manager import honeypot_manager
from app.reporting.pdf_generator import pdf_generator

client = TestClient(app)

@pytest.fixture(scope="session", autouse=True)
def setup_db():
    Base.metadata.create_all(bind=engine)
    honeypot_manager.initialize_db_records()
    yield

def test_health_check():
    response = client.get("/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert "PHANTOM-X" in data["app_name"]

def test_list_honeypots():
    response = client.get("/api/honeypots")
    assert response.status_code == 200
    services = response.json()
    assert len(services) >= 5
    service_names = [s["name"] for s in services]
    assert "SSH Honeypot" in service_names
    assert "HTTP Honeypot" in service_names
    assert "IoT Device Honeypot" in service_names
    assert "Fake Database Honeypot" in service_names
    assert "Telnet Honeypot" in service_names

def test_command_analyzer():
    res = analyze_command("cat /etc/shadow && sudo -l")
    assert res["has_suspicious_patterns"] is True
    assert "Privilege Escalation" in res["detected_categories"]
    assert res["threat_points"] >= 40
    assert res["risk_level"] == "Critical"

def test_ai_detector():
    event_res = threat_detector.analyze_event(
        service_name="SSH Honeypot",
        dest_port=2222,
        event_type="AUTH_FAILED",
        payload="AUTH attempt root",
        command="",
        is_auth_failure=True,
        recent_frequency=8,
        unique_ports_count=1,
        targeted_services_count=1
    )
    assert event_res["threat_score"] > 30.0
    assert event_res["severity"] in ["Medium", "High", "Critical"]
    assert len(event_res["reasons"]) > 0

def test_simulation_ssh_bruteforce():
    # Make sure SSH honeypot is running
    honeypot_manager.services["SSH Honeypot"].start()
    response = client.post("/api/simulation/run", json={"scenario": "ssh_bruteforce", "intensity": "low"})
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    assert data["target_service"] == "SSH Honeypot"
    assert data["events_count"] >= 1

def test_simulation_http_probe():
    honeypot_manager.services["HTTP Honeypot"].start()
    response = client.post("/api/simulation/run", json={"scenario": "http_probe", "intensity": "low"})
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True
    assert data["target_service"] == "HTTP Honeypot"

def test_simulation_iot_mqtt():
    honeypot_manager.services["IoT Device Honeypot"].start()
    response = client.post("/api/simulation/run", json={"scenario": "iot_mqtt", "intensity": "low"})
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True

def test_simulation_db_probe():
    honeypot_manager.services["Fake Database Honeypot"].start()
    response = client.post("/api/simulation/run", json={"scenario": "db_probe", "intensity": "low"})
    assert response.status_code == 200
    data = response.json()
    assert data["success"] is True

def test_dashboard_stats():
    response = client.get("/api/dashboard/stats")
    assert response.status_code == 200
    stats = response.json()
    assert stats["total_attacks"] >= 1
    assert "SSH Brute-Force" in stats["attack_categories"] or len(stats["attack_categories"]) >= 1

def test_list_events():
    response = client.get("/api/events?limit=10")
    assert response.status_code == 200
    data = response.json()
    assert data["total"] >= 1
    assert len(data["events"]) >= 1

def test_threat_intel_summary():
    response = client.get("/api/threat-intel/summary")
    assert response.status_code == 200
    intel = response.json()
    assert "mitre_attack_mappings" in intel
    assert "recommended_defensive_posture" in intel

def test_pdf_report_generation():
    db = SessionLocal()
    filename = pdf_generator.generate_report(db)
    db.close()
    assert filename.endswith(".pdf")
    
    # Download check
    dl_response = client.get(f"/api/reports/download/{filename}")
    assert dl_response.status_code == 200
    assert dl_response.headers["content-type"] == "application/pdf"
