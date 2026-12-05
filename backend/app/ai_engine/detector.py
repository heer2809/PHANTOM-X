import os
import json
import joblib
import numpy as np
from pathlib import Path
from typing import Dict, Any, List

from app.config import settings
from app.ai_engine.command_analyzer import analyze_command
from app.ai_engine.rule_engine import evaluate_rules
from app.ai_engine.threat_scorer import calculate_threat_score

MODEL_DIR = settings.MODEL_DIR
CLASSIFIER_PATH = MODEL_DIR / "classifier_model.joblib"
ANOMALY_PATH = MODEL_DIR / "anomaly_model.joblib"
META_PATH = MODEL_DIR / "model_metadata.json"

class ThreatDetector:
    def __init__(self):
        self.classifier = None
        self.anomaly_detector = None
        self.metadata = {}
        self.load_models()

    def load_models(self):
        try:
            if CLASSIFIER_PATH.exists() and ANOMALY_PATH.exists():
                self.classifier = joblib.load(CLASSIFIER_PATH)
                self.anomaly_detector = joblib.load(ANOMALY_PATH)
                if META_PATH.exists():
                    with open(META_PATH, "r") as f:
                        self.metadata = json.load(f)
                print("[+] AI ThreatDetector successfully loaded ML models.")
            else:
                print("[-] Warning: Model files not found. Using rule-based fallback.")
        except Exception as e:
            print(f"[-] Error loading AI models: {e}. Fallback enabled.")

    def _extract_features(
        self,
        service_name: str,
        dest_port: int,
        event_type: str,
        payload: str,
        command: str,
        is_auth_failure: bool,
        recent_frequency: int,
        targeted_services_count: int,
        cmd_analysis: Dict[str, Any]
    ) -> np.ndarray:
        # Encode port category
        if dest_port == 22 or "ssh" in service_name.lower():
            port_cat = 1.0
        elif dest_port == 23 or "telnet" in service_name.lower():
            port_cat = 2.0
        elif dest_port in [80, 8080, 443] or "http" in service_name.lower():
            port_cat = 3.0
        elif dest_port in [1883, 8883] or "mqtt" in service_name.lower() or "iot" in service_name.lower():
            port_cat = 4.0
        elif dest_port in [3306, 5432, 6379] or "db" in service_name.lower():
            port_cat = 5.0
        else:
            port_cat = 6.0

        full_text = f"{payload} {command}"
        payload_len = float(len(full_text))
        
        # Suspicious keywords count
        kw_count = float(len(cmd_analysis.get("detected_categories", [])))
        if "union" in full_text.lower() or "select" in full_text.lower() or "../" in full_text:
            kw_count += 2.0

        auth_val = 1.0 if is_auth_failure else 0.0
        freq_val = float(max(1, recent_frequency))
        services_val = float(max(1, targeted_services_count))
        cmd_comp_val = float(cmd_analysis.get("chaining_count", 0))
        unusual_val = 1.0 if (kw_count > 0 or cmd_comp_val > 0 or port_cat == 6.0) else 0.0

        return np.array([[
            payload_len,
            kw_count,
            auth_val,
            port_cat,
            freq_val,
            services_val,
            cmd_comp_val,
            unusual_val
        ]])

    def analyze_event(
        self,
        service_name: str,
        dest_port: int,
        event_type: str,
        payload: str = "",
        command: str = "",
        is_auth_failure: bool = False,
        recent_frequency: int = 1,
        unique_ports_count: int = 1,
        targeted_services_count: int = 1
    ) -> Dict[str, Any]:
        # 1. Shell / Command NLP & Heuristic Analysis
        cmd_analysis = analyze_command(command or payload)

        # 2. Rule-Based Evaluation
        rule_eval = evaluate_rules(
            service_name=service_name,
            event_type=event_type,
            payload=payload,
            command=command,
            recent_events_count=recent_frequency,
            unique_ports_count=unique_ports_count,
            is_auth_failure=is_auth_failure
        )

        # 3. Machine Learning Inference
        features = self._extract_features(
            service_name=service_name,
            dest_port=dest_port,
            event_type=event_type,
            payload=payload,
            command=command,
            is_auth_failure=is_auth_failure,
            recent_frequency=recent_frequency,
            targeted_services_count=targeted_services_count,
            cmd_analysis=cmd_analysis
        )

        is_anomaly = False
        anomaly_score = 0.0
        category = "Unknown Suspicious Event"
        confidence = 0.85
        detection_method = "Hybrid (AI + Rule-Based)"

        if self.anomaly_detector is not None:
            try:
                # Isolation Forest returns -1 for anomaly, 1 for inlier
                pred = self.anomaly_detector.predict(features)[0]
                raw_score = self.anomaly_detector.decision_function(features)[0]
                is_anomaly = bool(pred == -1)
                anomaly_score = float(round(-raw_score, 3))
            except Exception as e:
                print(f"Anomaly detector error: {e}")

        if self.classifier is not None:
            try:
                cat_idx = self.classifier.predict(features)[0]
                probs = self.classifier.predict_proba(features)[0]
                confidence = float(round(probs[cat_idx], 3))
                categories_list = self.metadata.get("categories", [])
                if 0 <= cat_idx < len(categories_list):
                    category = categories_list[cat_idx]
            except Exception as e:
                print(f"Classifier error: {e}")
        else:
            # Heuristic category fallback
            if is_auth_failure and "ssh" in service_name.lower():
                category = "SSH Brute-Force"
            elif unique_ports_count >= 3 or "scan" in event_type.lower():
                category = "Port Scanning"
            elif cmd_analysis.get("has_suspicious_patterns"):
                category = "Suspicious Shell Command"
            elif "http" in service_name.lower():
                category = "HTTP Probing"
            elif "iot" in service_name.lower() or "mqtt" in service_name.lower():
                category = "IoT Unauthorized Access"
            elif "db" in service_name.lower():
                category = "Database Enumeration"
            else:
                category = "Credential Guessing"

        # 4. Threat Scoring & Severity
        threat_eval = calculate_threat_score(
            rule_score=rule_eval["rule_score"],
            rule_reasons=rule_eval["reasons"],
            command_analysis=cmd_analysis,
            is_anomaly=is_anomaly,
            anomaly_score=anomaly_score,
            is_auth_failure=is_auth_failure,
            recent_frequency=recent_frequency,
            targeted_services_count=targeted_services_count,
            classifier_category=category,
            classifier_confidence=confidence
        )

        return {
            "category": category,
            "confidence": confidence,
            "threat_score": threat_eval["threat_score"],
            "severity": threat_eval["severity"],
            "reasons": threat_eval["reasons"],
            "detection_method": detection_method,
            "is_anomaly": is_anomaly,
            "anomaly_score": anomaly_score,
            "command_analysis": cmd_analysis,
            "triggered_rules": rule_eval["triggered_rules"]
        }

threat_detector = ThreatDetector()
