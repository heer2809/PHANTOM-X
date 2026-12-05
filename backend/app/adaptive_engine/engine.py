import json
from typing import Dict, Any, List
from datetime import datetime
from sqlalchemy.orm import Session
from app.models import DeceptionProfile, SystemLog

DEFAULT_PROFILES = {
    "SSH Honeypot": {
        "Basic": {
            "emulated_os": "Ubuntu 20.04.5 LTS",
            "exposed_routes": ["/bin/sh", "/bin/ls"],
            "fake_tokens_enabled": False,
            "delay_ms": 50,
            "canary_data": {}
        },
        "Intermediate": {
            "emulated_os": "Ubuntu 22.04 LTS (Kernel 5.15.0-generic)",
            "exposed_routes": ["/bin/bash", "/usr/bin/python3", "/etc/hosts", "/var/log/syslog"],
            "fake_tokens_enabled": True,
            "delay_ms": 120,
            "canary_data": {
                "fake_env": "ENV=staging\nDB_HOST=10.0.0.15\nDB_PASS=decoy_pass_9921",
                "history_hint": "curl -O http://internal.assets/backup.sql"
            }
        },
        "Advanced": {
            "emulated_os": "Debian GNU/Linux 12 (bookworm) Enterprise Cloud Node",
            "exposed_routes": [
                "/etc/shadow.bak", "/root/.ssh/id_rsa", "/opt/docker/daemon.json",
                "/home/admin/.aws/credentials", "/var/run/docker.sock"
            ],
            "fake_tokens_enabled": True,
            "delay_ms": 250,
            "canary_data": {
                "aws_key": "AKIAIOSFODNN7DECOYCANARY",
                "jwt_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.decoy_payload_token_x99",
                "honey_file": "/var/backups/corporate_db_dump.sql"
            }
        }
    },
    "HTTP Honeypot": {
        "Basic": {
            "emulated_os": "Embedded Linux Web Server",
            "exposed_routes": ["/", "/login", "/admin"],
            "fake_tokens_enabled": False,
            "delay_ms": 40,
            "canary_data": {}
        },
        "Intermediate": {
            "emulated_os": "Apache/2.4.52 (Ubuntu) OpenSSL/3.0.2",
            "exposed_routes": ["/", "/login", "/admin", "/phpmyadmin", "/wp-login.php", "/api/v1/system/status"],
            "fake_tokens_enabled": True,
            "delay_ms": 100,
            "canary_data": {
                "cookie": "DECOY_SESSION_ID=a8f9c04b31e; Path=/; HttpOnly",
                "api_endpoint": "/api/v1/debug/telemetry"
            }
        },
        "Advanced": {
            "emulated_os": "nginx/1.22.1 + Gunicorn Cluster Node",
            "exposed_routes": [
                "/", "/admin", "/phpmyadmin", "/wp-admin", "/.env", "/.git/config",
                "/api/v2/internal/config", "/actuator/env", "/debug/vars", "/backup.tar.gz"
            ],
            "fake_tokens_enabled": True,
            "delay_ms": 200,
            "canary_data": {
                "env_leak": "DATABASE_URL=postgres://admin:canary_db_secret@db.internal:5432/production\nSECRET_KEY=canary_vault_super_key_x81",
                "git_leak": "[remote \"origin\"]\n\turl = https://github.com/internal-corp/core-infra.git"
            }
        }
    },
    "IoT Device Honeypot": {
        "Basic": {
            "emulated_os": "Embedded RTOS v3.2",
            "exposed_routes": ["home/security/cam01/stream"],
            "fake_tokens_enabled": False,
            "delay_ms": 30,
            "device_identities": {
                "active_devices": ["Smart Camera (Hikvision DS-2CD2042WD)"]
            }
        },
        "Intermediate": {
            "emulated_os": "OpenWrt 22.03 MIPS-based Gateway",
            "exposed_routes": [
                "home/security/cam01/stream",
                "gateway/router/status",
                "scada/sensor/temp_pressure"
            ],
            "fake_tokens_enabled": True,
            "delay_ms": 80,
            "device_identities": {
                "active_devices": [
                    "Smart Camera (Hikvision DS-2CD2042WD)",
                    "Smart Router (OpenWrt AX3000)",
                    "Industrial Sensor (Siemens SIMATIC IOT2000)"
                ]
            }
        },
        "Advanced": {
            "emulated_os": "Industrial SCADA / Zigbee Hub Hybrid Firmware v4.8",
            "exposed_routes": [
                "home/security/cam01/stream",
                "gateway/router/status",
                "scada/sensor/temp_pressure",
                "iot/hub/actuator",
                "scada/plc/valves/override",
                "smartgrid/meter/tamper_alert"
            ],
            "fake_tokens_enabled": True,
            "delay_ms": 150,
            "device_identities": {
                "active_devices": [
                    "Smart Camera (Hikvision DS-2CD2042WD)",
                    "Smart Router (OpenWrt AX3000)",
                    "Industrial Sensor (Siemens SIMATIC IOT2000)",
                    "Smart Home Gateway (Zigbee / Matter Hub)",
                    "Industrial PLC Valve Actuator (Modbus/MQTT Bridge)",
                    "Smart Energy Meter Grid Node"
                ]
            }
        }
    },
    "Fake Database Honeypot": {
        "Basic": {
            "emulated_os": "MySQL 5.7.35 Decoy Instance",
            "exposed_routes": ["information_schema", "test_db"],
            "fake_tokens_enabled": False,
            "delay_ms": 60,
            "canary_data": {}
        },
        "Intermediate": {
            "emulated_os": "MySQL 8.0.32-commercial",
            "exposed_routes": ["information_schema", "performance_schema", "customer_portal", "orders_db"],
            "fake_tokens_enabled": True,
            "delay_ms": 110,
            "canary_data": {
                "sample_tables": ["users", "orders", "api_tokens"]
            }
        },
        "Advanced": {
            "emulated_os": "Percona XtraDB Cluster 8.0.30 High-Availability",
            "exposed_routes": [
                "information_schema", "mysql", "customer_vault", "financial_records",
                "payment_gateways", "employee_ssn_synthetic"
            ],
            "fake_tokens_enabled": True,
            "delay_ms": 180,
            "canary_data": {
                "decoy_card_records": "CC_NUMBER=4111********1111; EXP=12/28",
                "api_credential_table": "INSERT INTO keys VALUES ('stripe_sk_canary_live_98124')"
            }
        }
    },
    "Telnet Honeypot": {
        "Basic": {
            "emulated_os": "BusyBox v1.22.1 on Linux 3.10",
            "exposed_routes": ["/bin/busybox", "/bin/sh"],
            "fake_tokens_enabled": False,
            "delay_ms": 30,
            "canary_data": {}
        },
        "Intermediate": {
            "emulated_os": "BusyBox v1.30.1 (Decoy Router ash shell)",
            "exposed_routes": ["/bin/busybox", "/bin/sh", "/proc/mounts", "/tmp"],
            "fake_tokens_enabled": True,
            "delay_ms": 90,
            "canary_data": {
                "nvram_fake": "nvram get http_username=admin"
            }
        },
        "Advanced": {
            "emulated_os": "Cisco IOS-XE / MikroTik RouterOS Emulated Shell",
            "exposed_routes": ["/etc/config", "/tmp/dropbear", "/bin/busybox", "/proc/net/arp"],
            "fake_tokens_enabled": True,
            "delay_ms": 170,
            "canary_data": {
                "router_pass": "enable_secret=$1$mF8q$fake_cisco_hash_canary"
            }
        }
    }
}

class AdaptiveDeceptionEngine:
    def evaluate_and_adapt(
        self,
        db: Session,
        service_name: str,
        threat_score: float,
        consecutive_events: int
    ) -> Dict[str, Any]:
        """
        Dynamically upgrades or tunes deception profile level based on attacker behavior.
        Thresholds:
        - consecutive_events >= 5 or threat_score >= 75 -> Advanced Profile
        - consecutive_events >= 2 or threat_score >= 40 -> Intermediate Profile
        - else -> Basic Profile
        """
        profile_record = db.query(DeceptionProfile).filter_by(service_name=service_name).first()
        if not profile_record:
            profile_record = DeceptionProfile(
                service_name=service_name,
                profile_level="Basic",
                active=True,
                exposed_routes=json.dumps(["/"]),
                emulated_os="Generic Linux Decoy",
                device_identities=json.dumps({}),
                fake_tokens_enabled=False,
                delay_ms=50
            )
            db.add(profile_record)
            db.commit()
            db.refresh(profile_record)

        current_level = profile_record.profile_level
        new_level = current_level

        if threat_score >= 75.0 or consecutive_events >= 6:
            new_level = "Advanced"
        elif threat_score >= 35.0 or consecutive_events >= 3:
            if current_level != "Advanced":
                new_level = "Intermediate"

        adapted = False
        service_presets = DEFAULT_PROFILES.get(service_name, {})
        preset = service_presets.get(new_level, {})

        if new_level != current_level:
            profile_record.profile_level = new_level
            profile_record.emulated_os = preset.get("emulated_os", profile_record.emulated_os)
            profile_record.exposed_routes = json.dumps(preset.get("exposed_routes", []))
            profile_record.fake_tokens_enabled = preset.get("fake_tokens_enabled", True)
            profile_record.delay_ms = preset.get("delay_ms", 120)
            if "device_identities" in preset:
                profile_record.device_identities = json.dumps(preset["device_identities"])
            
            profile_record.updated_at = datetime.utcnow()
            db.commit()
            db.refresh(profile_record)
            adapted = True

            # Record system log
            log_msg = f"Adaptive Deception Triggered: '{service_name}' shifted from {current_level} -> {new_level} (Threat Score: {threat_score}, Interactions: {consecutive_events})"
            sys_log = SystemLog(level="WARNING", source="AdaptiveEngine", message=log_msg)
            db.add(sys_log)
            db.commit()

        return {
            "service_name": service_name,
            "adapted": adapted,
            "previous_level": current_level,
            "current_level": new_level,
            "active_preset": preset
        }

    def get_profile(self, db: Session, service_name: str) -> Dict[str, Any]:
        profile = db.query(DeceptionProfile).filter_by(service_name=service_name).first()
        if not profile:
            # Create default
            presets = DEFAULT_PROFILES.get(service_name, {}).get("Basic", {})
            profile = DeceptionProfile(
                service_name=service_name,
                profile_level="Basic",
                active=True,
                exposed_routes=json.dumps(presets.get("exposed_routes", ["/"])),
                emulated_os=presets.get("emulated_os", "Generic Linux Decoy"),
                device_identities=json.dumps(presets.get("device_identities", {})),
                fake_tokens_enabled=presets.get("fake_tokens_enabled", False),
                delay_ms=presets.get("delay_ms", 50)
            )
            db.add(profile)
            db.commit()
            db.refresh(profile)
        return profile.to_dict()

adaptive_engine = AdaptiveDeceptionEngine()
