import os
import json
import random
import numpy as np
import joblib
from pathlib import Path
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score

MODEL_DIR = Path(__file__).resolve().parent / "models_store"
MODEL_DIR.mkdir(parents=True, exist_ok=True)

CATEGORIES = [
    "SSH Brute-Force",
    "Port Scanning",
    "Credential Guessing",
    "Suspicious Shell Command",
    "HTTP Probing",
    "IoT Unauthorized Access",
    "Database Enumeration",
    "Normal / Low Risk"
]

CATEGORY_TO_INT = {cat: i for i, cat in enumerate(CATEGORIES)}
INT_TO_CATEGORY = {i: cat for i, cat in enumerate(CATEGORIES)}

def generate_synthetic_attack_dataset(num_samples: int = 4000):
    """
    Generates realistic, labeled synthetic feature vectors representing
    various honeypot attack types and normal background traffic.
    Features:
    0: payload_length (0 to 1000)
    1: suspicious_keyword_count (0 to 10)
    2: is_auth_failure (0 or 1)
    3: port_category (1=SSH, 2=Telnet, 3=HTTP, 4=MQTT, 5=DB, 6=Scan/Other)
    4: connection_frequency (attempts per minute: 1 to 100)
    5: targeted_service_count (1 to 5)
    6: command_complexity (pipes, redirects, subshells: 0 to 8)
    7: unusual_header_or_topic (0 or 1)
    """
    X = []
    y = []

    for _ in range(num_samples):
        cat = random.choice(CATEGORIES)
        
        if cat == "SSH Brute-Force":
            payload_len = random.randint(5, 30)
            keywords = random.randint(0, 1)
            is_auth = 1
            port_cat = 1
            freq = random.randint(15, 80) # High frequency auth attempts
            targeted_services = random.randint(1, 2)
            cmd_comp = 0
            unusual = 0
            
        elif cat == "Port Scanning":
            payload_len = random.randint(0, 10)
            keywords = 0
            is_auth = 0
            port_cat = 6
            freq = random.randint(30, 100) # Rapid scan across ports
            targeted_services = random.randint(3, 5) # Probes multiple services
            cmd_comp = 0
            unusual = 1
            
        elif cat == "Credential Guessing":
            payload_len = random.randint(8, 40)
            keywords = random.randint(0, 2)
            is_auth = 1
            port_cat = random.choice([1, 2, 3, 5])
            freq = random.randint(8, 35)
            targeted_services = random.randint(1, 3)
            cmd_comp = 0
            unusual = 0
            
        elif cat == "Suspicious Shell Command":
            payload_len = random.randint(15, 250)
            keywords = random.randint(2, 8) # 'sudo', 'cat /etc/shadow', 'curl', 'wget'
            is_auth = 0
            port_cat = random.choice([1, 2])
            freq = random.randint(2, 20)
            targeted_services = random.randint(1, 2)
            cmd_comp = random.randint(1, 6) # pipes, redirects
            unusual = 1
            
        elif cat == "HTTP Probing":
            payload_len = random.randint(20, 300)
            keywords = random.randint(1, 5) # SQLi, path traversal '../', etc.
            is_auth = random.choice([0, 1])
            port_cat = 3
            freq = random.randint(5, 45)
            targeted_services = random.randint(1, 2)
            cmd_comp = random.randint(0, 2)
            unusual = 1
            
        elif cat == "IoT Unauthorized Access":
            payload_len = random.randint(10, 150)
            keywords = random.randint(1, 4)
            is_auth = random.choice([0, 1])
            port_cat = 4 # MQTT
            freq = random.randint(4, 30)
            targeted_services = 1
            cmd_comp = 0
            unusual = 1 # wildcard subscription or unauthorized pub
            
        elif cat == "Database Enumeration":
            payload_len = random.randint(20, 200)
            keywords = random.randint(2, 6) # SELECT, UNION, information_schema
            is_auth = random.choice([0, 1])
            port_cat = 5 # DB
            freq = random.randint(3, 25)
            targeted_services = 1
            cmd_comp = random.randint(0, 3)
            unusual = 1
            
        else: # Normal / Low Risk
            payload_len = random.randint(2, 40)
            keywords = 0
            is_auth = 0
            port_cat = random.choice([1, 2, 3, 4, 5])
            freq = random.randint(1, 5) # Very low frequency
            targeted_services = 1
            cmd_comp = 0
            unusual = 0

        # Add slight Gaussian noise to avoid pure discrete patterns
        features = [
            max(0.0, float(payload_len) + np.random.normal(0, 1.5)),
            max(0.0, float(keywords)),
            float(is_auth),
            float(port_cat),
            max(1.0, float(freq) + np.random.normal(0, 2.0)),
            float(targeted_services),
            max(0.0, float(cmd_comp)),
            float(unusual)
        ]
        X.append(features)
        y.append(CATEGORY_TO_INT[cat])

    return np.array(X), np.array(y)

def train_and_save_models():
    print("[*] Generating synthetic cybersecurity dataset...")
    X, y = generate_synthetic_attack_dataset(num_samples=6000)
    
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print(f"[*] Training Random Forest Classifier on {len(X_train)} samples...")
    classifier = RandomForestClassifier(
        n_estimators=100,
        max_depth=14,
        random_state=42,
        class_weight="balanced"
    )
    classifier.fit(X_train, y_train)
    y_pred = classifier.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    print(f"[+] Random Forest Classifier Accuracy: {accuracy * 100:.2f}%")
    print(classification_report(y_test, y_pred, target_names=CATEGORIES))

    print("[*] Training Isolation Forest for Anomaly Detection...")
    # Train Isolation Forest predominantly on normal / low risk & moderate traffic samples
    normal_indices = np.where(y == CATEGORY_TO_INT["Normal / Low Risk"])[0]
    # Mix normal traffic with general samples for contamination fitting
    iso_train_X = X[normal_indices]
    
    isolation_forest = IsolationForest(
        n_estimators=100,
        contamination=0.08,
        random_state=42
    )
    isolation_forest.fit(iso_train_X if len(iso_train_X) > 200 else X_train)
    print("[+] Isolation Forest trained successfully.")

    # Save models and metadata
    classifier_path = MODEL_DIR / "classifier_model.joblib"
    anomaly_path = MODEL_DIR / "anomaly_model.joblib"
    meta_path = MODEL_DIR / "model_metadata.json"

    joblib.dump(classifier, classifier_path)
    joblib.dump(isolation_forest, anomaly_path)

    metadata = {
        "accuracy": float(accuracy),
        "categories": CATEGORIES,
        "n_samples": int(len(X)),
        "feature_names": [
            "payload_length",
            "suspicious_keyword_count",
            "is_auth_failure",
            "port_category",
            "connection_frequency",
            "targeted_service_count",
            "command_complexity",
            "unusual_payload_indicator"
        ],
        "training_time": str(np.datetime64('now')),
        "model_version": "1.0.0"
    }

    with open(meta_path, "w") as f:
        json.dump(metadata, f, indent=2)

    print(f"[+] All models and metadata saved to {MODEL_DIR}")
    return metadata

if __name__ == "__main__":
    train_and_save_models()
