"""
Module 7: Security, Governance & Ethical AI — Unified Mega-Lab Gateway

Covers Lessons 34-37 in a single SmartDine scenario:
  Lesson 34: AI Security & Threat Detection
  Lesson 35: Compliance Automation & Audit Trails
  Lesson 36: Data Privacy & AI Ethics
  Lesson 37: Supply Chain Security for AI/ML

All responses are simulated for educational purposes (mock mode).
"""

import os
import time
import random
import json
import math
import hashlib
from datetime import datetime, timedelta
from collections import defaultdict, deque
from copy import deepcopy
from flask import Flask, jsonify, request
from prometheus_client import (
    Counter, Histogram, Gauge, Summary,
    generate_latest, CONTENT_TYPE_LATEST,
)

app = Flask(__name__)

SMARTDINE_SCENARIO = {
    "name": "SmartDine AI Trust & Regulatory Readiness",
    "context": "SmartDine is deploying AI-powered personalization, fraud detection, "
               "and recommendation models across 200 restaurants globally. A recent "
               "adversarial attack on their fraud detection model approved $2.3M in "
               "fraudulent transactions. EU regulators are demanding AI Act compliance. "
               "A third-party model from Hugging Face was found to contain a backdoor. "
               "Customer trust is at stake.",
    "regions": ["us-west", "us-east", "eu-west", "eu-central", "ap-south"],
    "ai_models": [
        "fraud-detection-v3.1",
        "menu-recommender-v2.0",
        "sentiment-analyzer-v1.5",
        "demand-forecaster-v4.2",
    ],
}

SECURITY_CONFIG = {
    "adversarial_detection_threshold": 0.85,
    "rate_limit_per_minute": 100,
    "anomaly_sensitivity": 0.90,
    "model_monitoring_interval_seconds": 30,
    "auto_block_enabled": True,
    "max_confidence_deviation": 0.15,
    "api_extraction_threshold": 50,
}

COMPLIANCE_CONFIG = {
    "required_regulations": ["GDPR", "HIPAA", "SOC2", "PCI_DSS", "AI_ACT"],
    "evidence_retention_days": 2555,
    "audit_frequency": "continuous",
    "policy_enforcement": "automatic",
    "max_violation_response_minutes": 5,
    "compliance_target_percent": 98.0,
}

PRIVACY_ETHICS_CONFIG = {
    "dp_epsilon": 1.0,
    "dp_delta": 1e-5,
    "bias_threshold": 0.80,
    "fairness_metric": "demographic_parity",
    "explainability_required": True,
    "federated_min_participants": 5,
    "pii_detection_enabled": True,
}

SUPPLY_CHAIN_CONFIG = {
    "signing_required": True,
    "backdoor_detection_threshold": 0.80,
    "integrity_check_interval_minutes": 60,
    "approved_sources": ["huggingface_verified", "tensorflow_official", "pytorch_official"],
    "trusted_signers": ["ml-engineer@smartdine.com", "senior-ml@smartdine.com", "security@smartdine.com"],
    "auto_rollback_enabled": True,
}

# ── Prometheus Metrics ──────────────────────────────────────────────────────

API_REQUESTS = Counter("m7_api_requests_total", "API requests", ["endpoint"])

THREATS_DETECTED = Counter("m7_threats_detected_total", "Threats detected", ["threat_type"])
ADVERSARIAL_SCORE = Gauge("m7_adversarial_detection_score", "Adversarial detection confidence")
API_ANOMALY_RATE = Gauge("m7_api_anomaly_rate", "API anomaly rate")
INCIDENT_RESPONSE_TIME = Histogram("m7_incident_response_seconds", "Incident response time",
                                    buckets=[10, 30, 60, 120, 300, 600])
THREATS_BLOCKED = Counter("m7_threats_blocked_total", "Threats blocked", ["method"])
MODEL_SECURITY_SCORE = Gauge("m7_model_security_score", "Model security score")

COMPLIANCE_CHECKS = Counter("m7_compliance_checks_total", "Compliance checks", ["result"])
POLICY_VIOLATIONS = Counter("m7_policy_violations_total", "Policy violations", ["regulation"])
AUDIT_EVENTS = Counter("m7_audit_events_total", "Audit events logged")
COMPLIANCE_SCORE = Gauge("m7_compliance_score_percent", "Compliance score percentage")
REPORT_READINESS = Gauge("m7_report_readiness_percent", "Report readiness percentage")

DP_EPSILON = Gauge("m7_dp_epsilon_current", "Current differential privacy epsilon")
BIAS_SCORE = Gauge("m7_bias_score", "Bias detection score (lower=fairer)")
FEDERATED_ACCURACY = Gauge("m7_federated_accuracy", "Federated learning accuracy")
EXPLAINABILITY_COVERAGE = Gauge("m7_explainability_coverage_percent", "Explainability coverage")
FAIRNESS_RATIO = Gauge("m7_fairness_ratio", "Fairness ratio across groups")

MODELS_REGISTERED = Gauge("m7_models_registered", "Models in registry")
MODELS_SIGNED = Gauge("m7_models_signed", "Signed models")
MODELS_VALIDATED = Counter("m7_models_validated_total", "Models validated", ["result"])
INTEGRITY_CHECKS = Counter("m7_integrity_checks_total", "Integrity checks", ["result"])
ATTACKS_BLOCKED = Counter("m7_supply_chain_attacks_blocked_total", "Supply chain attacks blocked", ["attack_type"])
SIGNING_TIME = Histogram("m7_signing_seconds", "Signing time")
VALIDATION_TIME = Histogram("m7_validation_seconds", "Validation time")

# ── In-Memory Data Stores ───────────────────────────────────────────────────

security_events = []
threat_log = []
compliance_audit_trail = []
compliance_check_history = []
privacy_operations = []
bias_reports = []
federated_rounds = []

MODEL_REGISTRY = {
    "fraud-detection-v3.1": {
        "name": "fraud-detection-v3.1", "version": "3.1",
        "author": "jane.smith@smartdine.com", "created": "2024-01-15T10:30:00Z",
        "status": "approved", "signed": True,
        "signer": "ml-engineer@smartdine.com",
        "signature": "sha256:a8f2d7e3b1c9f4a5d6e8f2a3b4c5d6e7f8a9b0c1",
        "hash": "sha256:e3b0c44298fc1c149afbf4c8996fb924",
        "source": "internal", "accuracy": 0.994,
        "license": "Proprietary", "vulnerabilities": 0,
        "last_scan": "2024-01-20T08:00:00Z",
        "deployed": True, "deployment_env": "production"
    },
    "menu-recommender-v2.0": {
        "name": "menu-recommender-v2.0", "version": "2.0",
        "author": "bob.jones@smartdine.com", "created": "2024-01-10T14:00:00Z",
        "status": "approved", "signed": True,
        "signer": "senior-ml@smartdine.com",
        "signature": "sha256:b9c3e8f4a2d7b1c5e6f9a0b3c4d5e6f7a8b9c0d1",
        "hash": "sha256:d7a8fbb307d7809469ca9abcb0082e4f8",
        "source": "internal", "accuracy": 0.942,
        "license": "Proprietary", "vulnerabilities": 0,
        "last_scan": "2024-01-18T12:00:00Z",
        "deployed": True, "deployment_env": "production"
    },
    "sentiment-analyzer-v1.5": {
        "name": "sentiment-analyzer-v1.5", "version": "1.5",
        "author": "alice.wong@smartdine.com", "created": "2024-01-20T09:00:00Z",
        "status": "approved", "signed": True,
        "signer": "ml-engineer@smartdine.com",
        "signature": "sha256:c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9",
        "hash": "sha256:5d41402abc4b2a76b9719d911017c592",
        "source": "internal", "accuracy": 0.938,
        "license": "Apache-2.0", "vulnerabilities": 0,
        "last_scan": "2024-01-20T10:00:00Z",
        "deployed": True, "deployment_env": "production"
    },
    "demand-forecaster-v4.2": {
        "name": "demand-forecaster-v4.2", "version": "4.2",
        "author": "dave.chen@smartdine.com", "created": "2024-02-01T11:00:00Z",
        "status": "pending_review", "signed": False,
        "signer": None, "signature": None,
        "hash": "sha256:9f86d081884c7d659a2feaa0c55ad015",
        "source": "huggingface", "accuracy": 0.915,
        "license": "Apache-2.0", "vulnerabilities": 2,
        "last_scan": "2024-02-01T12:00:00Z",
        "deployed": False, "deployment_env": None
    },
}

PROVENANCE_CHAIN = [
    {
        "block_id": 0, "timestamp": "2024-01-10T08:00:00Z",
        "event": "genesis", "model": "system",
        "previous_hash": "0000000000000000",
        "hash": "sha256:genesis_block_hash_a1b2c3d4e5f6"
    },
    {
        "block_id": 1, "timestamp": "2024-01-15T10:30:00Z",
        "event": "model_trained", "model": "fraud-detection-v3.1",
        "details": {
            "training_data": {"source": "internal-transactions-v5", "size": "2M transactions", "checksum": "sha256:data_hash_001"},
            "code": {"git_commit": "abc1234", "branch": "main", "author": "jane.smith@smartdine.com"},
            "hyperparameters": {"learning_rate": 0.001, "epochs": 50, "batch_size": 256},
            "infrastructure": {"cloud": "AWS", "gpu": "4x A100", "region": "us-east-1"},
            "training_time": "18 hours", "accuracy": 0.994
        },
        "previous_hash": "sha256:genesis_block_hash_a1b2c3d4e5f6",
        "hash": "sha256:block_1_hash_f7a8b9c0d1e2"
    },
    {
        "block_id": 2, "timestamp": "2024-01-16T09:00:00Z",
        "event": "model_signed", "model": "fraud-detection-v3.1",
        "details": {"signer": "ml-engineer@smartdine.com", "algorithm": "GPG-RSA-4096"},
        "previous_hash": "sha256:block_1_hash_f7a8b9c0d1e2",
        "hash": "sha256:block_2_hash_a3b4c5d6e7f8"
    },
    {
        "block_id": 3, "timestamp": "2024-01-17T11:00:00Z",
        "event": "model_deployed", "model": "fraud-detection-v3.1",
        "details": {"environment": "production", "deployer": "devops@smartdine.com", "signature_verified": True},
        "previous_hash": "sha256:block_2_hash_a3b4c5d6e7f8",
        "hash": "sha256:block_3_hash_b5c6d7e8f9a0"
    },
]

IMMUTABLE_AUDIT_LOG = []

COMPLIANCE_POLICIES = {
    "gdpr_data_retention": {
        "regulation": "GDPR", "name": "Data Retention Policy",
        "description": "Personal data must be deleted within 30 days of consent withdrawal",
        "severity": "HIGH", "enabled": True,
        "check": "data_age_days <= 30 after consent_withdrawn"
    },
    "gdpr_right_to_deletion": {
        "regulation": "GDPR", "name": "Right to Deletion",
        "description": "Data subject deletion requests must be fulfilled within 72 hours",
        "severity": "CRITICAL", "enabled": True,
        "check": "deletion_request_age_hours <= 72"
    },
    "hipaa_phi_access": {
        "regulation": "HIPAA", "name": "PHI Access Logging",
        "description": "All access to Protected Health Information must be logged immutably",
        "severity": "CRITICAL", "enabled": True,
        "check": "phi_access_logged == True"
    },
    "hipaa_encryption": {
        "regulation": "HIPAA", "name": "Data Encryption",
        "description": "PHI must be encrypted at rest and in transit",
        "severity": "CRITICAL", "enabled": True,
        "check": "encryption_at_rest AND encryption_in_transit"
    },
    "soc2_access_control": {
        "regulation": "SOC2", "name": "Access Control",
        "description": "Users must have minimum necessary access (least privilege)",
        "severity": "HIGH", "enabled": True,
        "check": "user_permissions <= role_minimum"
    },
    "soc2_change_management": {
        "regulation": "SOC2", "name": "Change Management",
        "description": "All changes must go through approval workflow",
        "severity": "HIGH", "enabled": True,
        "check": "change_approved == True AND approver != author"
    },
    "pci_dss_card_data": {
        "regulation": "PCI_DSS", "name": "Card Data Protection",
        "description": "Payment card data must be tokenized, never stored in plaintext",
        "severity": "CRITICAL", "enabled": True,
        "check": "card_data_tokenized == True"
    },
    "ai_act_transparency": {
        "regulation": "AI_ACT", "name": "AI Transparency",
        "description": "High-risk AI decisions must be explainable to affected individuals",
        "severity": "HIGH", "enabled": True,
        "check": "explanation_available == True for high_risk_decisions"
    },
    "ai_act_bias_testing": {
        "regulation": "AI_ACT", "name": "Bias Testing",
        "description": "AI models must pass fairness testing before deployment",
        "severity": "HIGH", "enabled": True,
        "check": "bias_score <= threshold for all protected_groups"
    },
    "ai_act_record_keeping": {
        "regulation": "AI_ACT", "name": "Record Keeping",
        "description": "Complete model provenance and decision logs must be maintained",
        "severity": "HIGH", "enabled": True,
        "check": "provenance_chain_valid AND decision_logs_complete"
    },
}

# ── Helper Functions ────────────────────────────────────────────────────────

def _compute_hash(data: str) -> str:
    return "sha256:" + hashlib.sha256(data.encode()).hexdigest()[:32]

def _log_audit(layer: str, action: str, actor: str, details: dict):
    prev_hash = IMMUTABLE_AUDIT_LOG[-1]["hash"] if IMMUTABLE_AUDIT_LOG else "0000000000000000"
    entry = {
        "id": len(IMMUTABLE_AUDIT_LOG) + 1,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "layer": layer,
        "action": action,
        "actor": actor,
        "details": details,
        "previous_hash": prev_hash,
        "hash": _compute_hash(json.dumps(details) + prev_hash + str(time.time()))
    }
    IMMUTABLE_AUDIT_LOG.append(entry)
    AUDIT_EVENTS.inc()
    return entry

def _add_provenance_block(event: str, model: str, details: dict):
    prev = PROVENANCE_CHAIN[-1]
    block = {
        "block_id": prev["block_id"] + 1,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "event": event, "model": model, "details": details,
        "previous_hash": prev["hash"],
        "hash": _compute_hash(json.dumps(details) + prev["hash"])
    }
    PROVENANCE_CHAIN.append(block)
    return block

# ── Initialize Gauges ───────────────────────────────────────────────────────

ADVERSARIAL_SCORE.set(0.0)
API_ANOMALY_RATE.set(0.02)
MODEL_SECURITY_SCORE.set(0.72)
COMPLIANCE_SCORE.set(85.0)
REPORT_READINESS.set(60.0)
DP_EPSILON.set(PRIVACY_ETHICS_CONFIG["dp_epsilon"])
BIAS_SCORE.set(0.15)
FEDERATED_ACCURACY.set(0.0)
EXPLAINABILITY_COVERAGE.set(45.0)
FAIRNESS_RATIO.set(0.78)
MODELS_REGISTERED.set(len(MODEL_REGISTRY))
MODELS_SIGNED.set(sum(1 for m in MODEL_REGISTRY.values() if m["signed"]))


# ═══════════════════════════════════════════════════════════════════════════
# HEALTH, METRICS, OVERVIEW
# ═══════════════════════════════════════════════════════════════════════════

@app.route("/health")
def health():
    return jsonify({
        "status": "healthy",
        "service": "SmartDine Security & Governance Gateway",
        "module": 7,
        "mode": "mock",
        "timestamp": datetime.utcnow().isoformat()
    })

@app.route("/metrics")
def metrics():
    return generate_latest(), 200, {"Content-Type": CONTENT_TYPE_LATEST}

@app.route("/overview")
def overview():
    API_REQUESTS.labels(endpoint="/overview").inc()
    return jsonify({
        "module": "Module 7: Security, Governance & Ethical AI",
        "scenario": SMARTDINE_SCENARIO["name"],
        "description": SMARTDINE_SCENARIO["context"],
        "lessons_covered": {
            "lesson_34": "AI Security & Threat Detection",
            "lesson_35": "Compliance Automation & Audit Trails",
            "lesson_36": "Data Privacy & AI Ethics",
            "lesson_37": "Supply Chain Security for AI/ML",
        },
        "stats": {
            "threats_detected": len(threat_log),
            "compliance_checks_run": len(compliance_check_history),
            "audit_trail_entries": len(IMMUTABLE_AUDIT_LOG),
            "privacy_operations": len(privacy_operations),
            "bias_reports": len(bias_reports),
            "models_registered": len(MODEL_REGISTRY),
            "models_signed": sum(1 for m in MODEL_REGISTRY.values() if m["signed"]),
            "provenance_chain_length": len(PROVENANCE_CHAIN),
        },
        "configs": {
            "security": SECURITY_CONFIG,
            "compliance": COMPLIANCE_CONFIG,
            "privacy_ethics": PRIVACY_ETHICS_CONFIG,
            "supply_chain": SUPPLY_CHAIN_CONFIG,
        },
    })


# ═══════════════════════════════════════════════════════════════════════════
# LESSON 34: AI SECURITY & THREAT DETECTION
# ═══════════════════════════════════════════════════════════════════════════

@app.route("/security/scan", methods=["POST"])
def security_scan_input():
    """Scan an API request for adversarial content"""
    API_REQUESTS.labels(endpoint="/security/scan").inc()
    data = request.json or {}

    input_type = data.get("input_type", "transaction")
    simulate_attack = data.get("simulate_attack", False)
    attack_type = data.get("attack_type", "adversarial_perturbation")

    start_time = time.time()
    threshold = SECURITY_CONFIG["adversarial_detection_threshold"]

    if simulate_attack:
        adversarial_probability = random.uniform(0.75, 0.99)
        confidence_anomaly = True
        ensemble_disagreement = random.uniform(0.35, 0.65)
        z_score = random.uniform(3.5, 8.0)
    else:
        adversarial_probability = random.uniform(0.01, 0.12)
        confidence_anomaly = False
        ensemble_disagreement = random.uniform(0.01, 0.10)
        z_score = random.uniform(0.2, 2.0)

    is_adversarial = adversarial_probability >= threshold

    detection_methods = {
        "statistical_anomaly": {
            "z_score": round(z_score, 2),
            "threshold": 3.0,
            "result": "ANOMALOUS" if z_score > 3.0 else "NORMAL"
        },
        "confidence_analysis": {
            "model_confidence": round(random.uniform(0.98, 0.999) if simulate_attack else random.uniform(0.75, 0.95), 3),
            "confidence_anomaly": confidence_anomaly,
            "max_deviation": SECURITY_CONFIG["max_confidence_deviation"],
            "result": "SUSPICIOUS" if confidence_anomaly else "NORMAL"
        },
        "ensemble_disagreement": {
            "disagreement_score": round(ensemble_disagreement, 3),
            "threshold": 0.30,
            "models_checked": 3,
            "result": "DISAGREEMENT" if ensemble_disagreement > 0.30 else "AGREEMENT"
        },
        "feature_distribution": {
            "distribution_shift": round(random.uniform(0.4, 0.9) if simulate_attack else random.uniform(0.01, 0.08), 3),
            "result": "SHIFTED" if simulate_attack else "NORMAL"
        }
    }

    elapsed = round((time.time() - start_time) * 1000, 1)

    if is_adversarial:
        THREATS_DETECTED.labels(threat_type=attack_type).inc()
        THREATS_BLOCKED.labels(method="adversarial_detection").inc()
        action = "BLOCKED" if SECURITY_CONFIG["auto_block_enabled"] else "ALERT"
        _log_audit("security", "adversarial_blocked", "detector", {
            "input_type": input_type, "attack_type": attack_type,
            "probability": round(adversarial_probability, 3)
        })
    else:
        action = "ALLOWED"

    ADVERSARIAL_SCORE.set(round(adversarial_probability, 3))

    event = {
        "id": f"SEC-{len(security_events)+1:04d}",
        "input_type": input_type,
        "adversarial_probability": round(adversarial_probability, 3),
        "detection_threshold": threshold,
        "is_adversarial": is_adversarial,
        "detection_methods": detection_methods,
        "action": action,
        "detection_latency_ms": elapsed,
        "timestamp": datetime.utcnow().isoformat(),
    }
    security_events.append(event)

    return jsonify({
        "scan_result": event,
        "security_config": {
            "threshold": threshold,
            "auto_block": SECURITY_CONFIG["auto_block_enabled"],
        },
        "lesson": "34 - AI Security & Threat Detection",
    })


@app.route("/security/monitor", methods=["GET"])
def security_monitor():
    """View model security monitoring dashboard"""
    API_REQUESTS.labels(endpoint="/security/monitor").inc()

    models_status = []
    for model_name in SMARTDINE_SCENARIO["ai_models"]:
        drift = random.uniform(0.001, 0.03)
        api_calls_per_min = random.randint(50, 200)
        unique_ips = random.randint(10, 50)
        confidence_mean = random.uniform(0.85, 0.95)
        confidence_std = random.uniform(0.02, 0.08)

        extraction_risk = api_calls_per_min > SECURITY_CONFIG["api_extraction_threshold"] and unique_ips < 5
        drift_alert = drift > SECURITY_CONFIG["max_confidence_deviation"]

        models_status.append({
            "model": model_name,
            "accuracy_drift": round(drift, 4),
            "drift_alert": drift_alert,
            "api_calls_per_minute": api_calls_per_min,
            "unique_source_ips": unique_ips,
            "extraction_risk": extraction_risk,
            "confidence_mean": round(confidence_mean, 3),
            "confidence_std": round(confidence_std, 3),
            "status": "WARNING" if (drift_alert or extraction_risk) else "HEALTHY"
        })

    healthy = sum(1 for m in models_status if m["status"] == "HEALTHY")
    score = round(healthy / len(models_status), 2)
    MODEL_SECURITY_SCORE.set(score)
    API_ANOMALY_RATE.set(round(random.uniform(0.01, 0.05), 3))

    return jsonify({
        "security_monitoring": {
            "models_monitored": len(models_status),
            "models_healthy": healthy,
            "models_with_alerts": len(models_status) - healthy,
            "monitoring_interval": f"{SECURITY_CONFIG['model_monitoring_interval_seconds']}s",
            "overall_security_score": score,
        },
        "model_details": models_status,
        "api_pattern_analysis": {
            "total_api_calls_last_hour": random.randint(5000, 15000),
            "unique_ips": random.randint(200, 500),
            "suspicious_patterns": random.randint(0, 3),
            "extraction_attempts_blocked": random.randint(0, 2),
        },
        "lesson": "34 - AI Security & Threat Detection",
    })


@app.route("/security/incident", methods=["POST"])
def security_incident():
    """Simulate a security incident and automated response"""
    API_REQUESTS.labels(endpoint="/security/incident").inc()
    data = request.json or {}

    incident_type = data.get("type", "adversarial_attack")

    scenarios = {
        "adversarial_attack": {
            "name": "Adversarial Attack on Fraud Detection",
            "description": "Attacker crafts transaction patterns that bypass fraud model",
            "severity": "CRITICAL",
            "detection_method": "Ensemble disagreement + confidence anomaly",
            "playbook": [
                {"step": 1, "action": "Block source IP", "time_seconds": 5},
                {"step": 2, "action": "Switch to fallback model", "time_seconds": 15},
                {"step": 3, "action": "Alert security team", "time_seconds": 3},
                {"step": 4, "action": "Capture forensic data", "time_seconds": 10},
                {"step": 5, "action": "Flag affected transactions for manual review", "time_seconds": 30},
            ],
        },
        "model_extraction": {
            "name": "Model Extraction Attempt",
            "description": "Systematic API queries attempting to recreate the model",
            "severity": "HIGH",
            "detection_method": "API pattern analysis + rate limiting",
            "playbook": [
                {"step": 1, "action": "Rate limit source IP", "time_seconds": 2},
                {"step": 2, "action": "Add prediction noise", "time_seconds": 5},
                {"step": 3, "action": "Log all queries for forensics", "time_seconds": 1},
                {"step": 4, "action": "Alert security team", "time_seconds": 3},
                {"step": 5, "action": "Block IP after threshold", "time_seconds": 10},
            ],
        },
        "data_poisoning": {
            "name": "Training Data Poisoning",
            "description": "Malicious data injected into training pipeline",
            "severity": "CRITICAL",
            "detection_method": "Data distribution analysis + provenance check",
            "playbook": [
                {"step": 1, "action": "Halt training pipeline", "time_seconds": 5},
                {"step": 2, "action": "Quarantine new data batch", "time_seconds": 10},
                {"step": 3, "action": "Verify data provenance checksums", "time_seconds": 30},
                {"step": 4, "action": "Roll back to last clean dataset", "time_seconds": 60},
                {"step": 5, "action": "Retrain model from clean checkpoint", "time_seconds": 120},
            ],
        },
        "model_inversion": {
            "name": "Model Inversion Attack",
            "description": "Attacker extracts private training data from model predictions",
            "severity": "HIGH",
            "detection_method": "Query pattern analysis + differential privacy check",
            "playbook": [
                {"step": 1, "action": "Detect systematic query patterns", "time_seconds": 10},
                {"step": 2, "action": "Apply differential privacy noise to outputs", "time_seconds": 5},
                {"step": 3, "action": "Rate limit suspicious client", "time_seconds": 2},
                {"step": 4, "action": "Alert privacy team", "time_seconds": 3},
                {"step": 5, "action": "Audit exposed data scope", "time_seconds": 60},
            ],
        },
    }

    scenario = scenarios.get(incident_type, scenarios["adversarial_attack"])
    total_response_time = sum(s["time_seconds"] for s in scenario["playbook"])
    INCIDENT_RESPONSE_TIME.observe(total_response_time)
    THREATS_DETECTED.labels(threat_type=incident_type).inc()

    _log_audit("security", "incident_response", "auto-responder", {
        "incident_type": incident_type, "severity": scenario["severity"],
        "response_time_seconds": total_response_time
    })

    threat_entry = {
        "id": f"THREAT-{len(threat_log)+1:04d}",
        "type": incident_type,
        "severity": scenario["severity"],
        "response_time_seconds": total_response_time,
        "timestamp": datetime.utcnow().isoformat(),
    }
    threat_log.append(threat_entry)

    return jsonify({
        "incident_response": {
            "incident": scenario,
            "total_response_time_seconds": total_response_time,
            "automated": True,
            "human_involvement": "Notified but not required for initial response",
        },
        "comparison": {
            "without_ai_security": {
                "detection_time": "12+ days",
                "response": "Manual investigation",
                "damage": "$2.3M+ (actual SmartDine incident)",
            },
            "with_ai_security": {
                "detection_time": f"{total_response_time} seconds",
                "response": "Automated playbook execution",
                "damage": "$0 (blocked before impact)",
            },
        },
        "lesson": "34 - AI Security & Threat Detection",
    })


@app.route("/security/threats", methods=["GET"])
def security_threats_summary():
    """View threat detection summary"""
    API_REQUESTS.labels(endpoint="/security/threats").inc()
    return jsonify({
        "threat_summary": {
            "total_events": len(security_events),
            "adversarial_detected": sum(1 for e in security_events if e.get("is_adversarial")),
            "blocked": sum(1 for e in security_events if e.get("action") == "BLOCKED"),
            "allowed": sum(1 for e in security_events if e.get("action") == "ALLOWED"),
            "avg_detection_latency_ms": round(
                sum(e.get("detection_latency_ms", 0) for e in security_events) / max(len(security_events), 1), 1
            ),
        },
        "incident_log": {
            "total_incidents": len(threat_log),
            "critical": sum(1 for t in threat_log if t["severity"] == "CRITICAL"),
            "high": sum(1 for t in threat_log if t["severity"] == "HIGH"),
            "avg_response_seconds": round(
                sum(t["response_time_seconds"] for t in threat_log) / max(len(threat_log), 1), 1
            ),
        },
        "recent_events": security_events[-5:],
        "recent_incidents": threat_log[-5:],
        "lesson": "34 - AI Security & Threat Detection",
    })


# ═══════════════════════════════════════════════════════════════════════════
# LESSON 35: COMPLIANCE AUTOMATION & AUDIT TRAILS
# ═══════════════════════════════════════════════════════════════════════════

@app.route("/compliance/policies", methods=["GET"])
def compliance_policies():
    """View all compliance policies (policy-as-code)"""
    API_REQUESTS.labels(endpoint="/compliance/policies").inc()

    policies = []
    for pid, policy in COMPLIANCE_POLICIES.items():
        policies.append({
            "id": pid,
            "regulation": policy["regulation"],
            "name": policy["name"],
            "description": policy["description"],
            "severity": policy["severity"],
            "enabled": policy["enabled"],
            "enforcement": "AUTOMATIC" if policy["enabled"] else "DISABLED",
            "check_logic": policy["check"],
        })

    by_regulation = defaultdict(int)
    for p in policies:
        by_regulation[p["regulation"]] += 1

    return jsonify({
        "policy_engine": "Compliance-as-Code Framework",
        "total_policies": len(policies),
        "by_regulation": dict(by_regulation),
        "enforcement_mode": COMPLIANCE_CONFIG["policy_enforcement"],
        "policies": policies,
        "advantage_over_manual": {
            "manual": "80-page PDF, nobody reads, honor system",
            "automated": f"{len(policies)} executable policies, enforced automatically, violations caught in <{COMPLIANCE_CONFIG['max_violation_response_minutes']} minutes"
        },
        "lesson": "35 - Compliance Automation & Audit Trails",
    })


@app.route("/compliance/check", methods=["POST"])
def compliance_check():
    """Run automated compliance scan"""
    API_REQUESTS.labels(endpoint="/compliance/check").inc()
    data = request.json or {}
    regulation_filter = data.get("regulation", None)

    results = []
    for pid, policy in COMPLIANCE_POLICIES.items():
        if regulation_filter and policy["regulation"] != regulation_filter:
            continue
        if not policy["enabled"]:
            continue

        passed = random.random() < 0.92
        if passed:
            COMPLIANCE_CHECKS.labels(result="pass").inc()
        else:
            COMPLIANCE_CHECKS.labels(result="fail").inc()
            POLICY_VIOLATIONS.labels(regulation=policy["regulation"]).inc()

        results.append({
            "policy_id": pid,
            "regulation": policy["regulation"],
            "name": policy["name"],
            "severity": policy["severity"],
            "status": "PASS" if passed else "VIOLATION",
            "evidence": f"Automated check at {datetime.utcnow().isoformat()}Z",
            "remediation": "Auto-remediated" if passed else policy["description"],
        })

    total = len(results)
    passed_count = sum(1 for r in results if r["status"] == "PASS")
    score = round(passed_count / max(total, 1) * 100, 1)
    COMPLIANCE_SCORE.set(score)

    check_record = {
        "id": f"CHK-{len(compliance_check_history)+1:04d}",
        "regulation": regulation_filter or "ALL",
        "score": score,
        "passed": passed_count,
        "failed": total - passed_count,
        "timestamp": datetime.utcnow().isoformat(),
    }
    compliance_check_history.append(check_record)

    _log_audit("compliance", "compliance_check", "policy-engine", {
        "regulation": regulation_filter or "ALL", "score": score
    })

    return jsonify({
        "compliance_scan": {
            "regulation": regulation_filter or "ALL",
            "total_policies_checked": total,
            "passed": passed_count,
            "violations": total - passed_count,
            "compliance_score": f"{score}%",
            "target": f"{COMPLIANCE_CONFIG['compliance_target_percent']}%",
            "status": "COMPLIANT" if score >= COMPLIANCE_CONFIG["compliance_target_percent"] else "NON_COMPLIANT",
        },
        "results": results,
        "comparison": {
            "manual_check": "160 hours/quarter, 5% coverage, 85% accuracy",
            "automated_check": f"Instant, 100% coverage, {score}% accuracy",
        },
        "lesson": "35 - Compliance Automation & Audit Trails",
    })


@app.route("/compliance/audit", methods=["GET"])
def compliance_audit_trail():
    """View immutable audit trail"""
    API_REQUESTS.labels(endpoint="/compliance/audit").inc()

    limit = request.args.get("limit", 20, type=int)
    layer_filter = request.args.get("layer", None)

    entries = IMMUTABLE_AUDIT_LOG
    if layer_filter:
        entries = [e for e in entries if e["layer"] == layer_filter]

    chain_valid = True
    for i in range(1, len(IMMUTABLE_AUDIT_LOG)):
        if IMMUTABLE_AUDIT_LOG[i]["previous_hash"] != IMMUTABLE_AUDIT_LOG[i-1]["hash"]:
            chain_valid = False
            break

    return jsonify({
        "audit_trail": {
            "total_entries": len(IMMUTABLE_AUDIT_LOG),
            "chain_integrity": "VALID" if chain_valid else "COMPROMISED",
            "technology": "Blockchain-inspired immutable logging",
            "retention": f"{COMPLIANCE_CONFIG['evidence_retention_days']} days ({COMPLIANCE_CONFIG['evidence_retention_days']//365} years)",
            "tamper_proof": True,
        },
        "entries": entries[-limit:],
        "regulatory_value": {
            "soc2": "Complete control evidence for Type II audit",
            "hipaa": "PHI access logging with 6-year retention",
            "gdpr": "Article 30 processing activities record",
            "ai_act": "Article 11 record-keeping for high-risk AI",
        },
        "lesson": "35 - Compliance Automation & Audit Trails",
    })


@app.route("/compliance/report", methods=["POST"])
def compliance_report():
    """Generate automated regulatory report"""
    API_REQUESTS.labels(endpoint="/compliance/report").inc()
    data = request.json or {}
    regulation = data.get("regulation", "GDPR")

    relevant_policies = [p for p in COMPLIANCE_POLICIES.values() if p["regulation"] == regulation]
    relevant_audits = [e for e in IMMUTABLE_AUDIT_LOG if regulation.lower() in str(e.get("details", {})).lower() or e["layer"] == "compliance"]
    recent_checks = [c for c in compliance_check_history if c["regulation"] in [regulation, "ALL"]]

    avg_score = round(
        sum(c["score"] for c in recent_checks) / max(len(recent_checks), 1), 1
    ) if recent_checks else 85.0

    REPORT_READINESS.set(min(100, avg_score + 10))

    report = {
        "regulation": regulation,
        "report_generated": datetime.utcnow().isoformat() + "Z",
        "period": "Q1 2024",
        "executive_summary": {
            "compliance_score": f"{avg_score}%",
            "policies_active": len(relevant_policies),
            "audit_entries": len(relevant_audits),
            "violations_detected": sum(1 for c in recent_checks if c.get("failed", 0) > 0),
            "violations_remediated": sum(1 for c in recent_checks if c.get("failed", 0) > 0),
            "status": "COMPLIANT" if avg_score >= 95 else "NEEDS_ATTENTION",
        },
        "controls": [
            {
                "policy": p["name"],
                "status": "EFFECTIVE",
                "evidence_count": random.randint(50, 500),
                "last_tested": datetime.utcnow().isoformat() + "Z",
            }
            for p in relevant_policies
        ],
        "auditor_access": {
            "portal": "https://compliance.smartdine.com/auditor",
            "evidence_downloadable": True,
            "onsite_visit_required": False,
        },
    }

    _log_audit("compliance", "report_generated", "system", {"regulation": regulation, "score": avg_score})

    return jsonify({
        "regulatory_report": report,
        "generation_time": "2 hours (automated)",
        "comparison": {
            "manual_preparation": "160 hours of frantic work ($32,000)",
            "automated_generation": "2 hours, zero stress ($400)",
            "savings": "$31,600 per quarterly report",
        },
        "lesson": "35 - Compliance Automation & Audit Trails",
    })


# ═══════════════════════════════════════════════════════════════════════════
# LESSON 36: DATA PRIVACY & AI ETHICS
# ═══════════════════════════════════════════════════════════════════════════

@app.route("/ethics/privacy", methods=["POST"])
def ethics_differential_privacy():
    """Demonstrate differential privacy training"""
    API_REQUESTS.labels(endpoint="/ethics/privacy").inc()
    data = request.json or {}

    epsilon = PRIVACY_ETHICS_CONFIG["dp_epsilon"]
    delta = PRIVACY_ETHICS_CONFIG["dp_delta"]
    dataset_size = data.get("dataset_size", 100000)

    if epsilon < 0.5:
        accuracy = round(random.uniform(0.90, 0.93), 3)
        privacy_level = "VERY_STRONG"
        privacy_risk_reduction = "99.5%"
    elif epsilon < 1.0:
        accuracy = round(random.uniform(0.93, 0.95), 3)
        privacy_level = "STRONG"
        privacy_risk_reduction = "99%"
    elif epsilon <= 2.0:
        accuracy = round(random.uniform(0.95, 0.97), 3)
        privacy_level = "MODERATE"
        privacy_risk_reduction = "95%"
    else:
        accuracy = round(random.uniform(0.97, 0.99), 3)
        privacy_level = "WEAK"
        privacy_risk_reduction = "70%"

    non_private_accuracy = round(accuracy + random.uniform(0.01, 0.03), 3)
    accuracy_cost = round((1 - accuracy / non_private_accuracy) * 100, 1)

    DP_EPSILON.set(epsilon)

    result = {
        "differential_privacy": {
            "epsilon": epsilon,
            "delta": delta,
            "privacy_level": privacy_level,
            "privacy_risk_reduction": privacy_risk_reduction,
            "mechanism": "Gaussian noise added to gradients during training",
        },
        "model_performance": {
            "private_accuracy": accuracy,
            "non_private_accuracy": non_private_accuracy,
            "accuracy_cost_percent": accuracy_cost,
            "dataset_size": dataset_size,
            "training_epochs": 10,
        },
        "privacy_guarantee": {
            "meaning": f"Any single individual's data changes the model output by at most e^{epsilon} = {round(math.exp(epsilon), 2)}x",
            "practical": f"An attacker cannot determine if any specific person was in the training data with probability > {round(1/(1+math.exp(-epsilon)), 3)}",
            "regulatory": "Satisfies GDPR data minimization and privacy-by-design requirements",
        },
        "epsilon_guide": {
            "strong": "epsilon < 1.0 (recommended for sensitive data like healthcare, finance)",
            "moderate": "epsilon 1.0-5.0 (acceptable for many applications)",
            "weak": "epsilon > 10.0 (barely private, avoid for sensitive data)",
            "current_setting": f"epsilon = {epsilon} ({privacy_level})",
        },
    }

    privacy_operations.append({
        "type": "dp_training",
        "epsilon": epsilon,
        "accuracy": accuracy,
        "timestamp": datetime.utcnow().isoformat(),
    })

    _log_audit("privacy", "dp_training", "ml-pipeline", {"epsilon": epsilon, "accuracy": accuracy})

    return jsonify({
        "dp_result": result,
        "lesson": "36 - Data Privacy & AI Ethics",
    })


@app.route("/ethics/bias", methods=["POST"])
def ethics_bias_detection():
    """Run bias detection on a model"""
    API_REQUESTS.labels(endpoint="/ethics/bias").inc()
    data = request.json or {}

    model_name = data.get("model", "fraud-detection-v3.1")
    protected_attributes = data.get("protected_attributes", ["gender", "age", "ethnicity"])
    threshold = PRIVACY_ETHICS_CONFIG["bias_threshold"]

    bias_results = []
    for attr in protected_attributes:
        if attr == "gender":
            group_a_rate = random.uniform(0.45, 0.55)
            group_b_rate = random.uniform(0.40, 0.50)
            groups = {"male": round(group_a_rate, 3), "female": round(group_b_rate, 3)}
        elif attr == "age":
            group_a_rate = random.uniform(0.48, 0.56)
            group_b_rate = random.uniform(0.42, 0.52)
            groups = {"18-40": round(group_a_rate, 3), "41-65": round(group_b_rate, 3)}
        else:
            group_a_rate = random.uniform(0.46, 0.54)
            group_b_rate = random.uniform(0.41, 0.51)
            groups = {"group_a": round(group_a_rate, 3), "group_b": round(group_b_rate, 3)}

        ratio = round(min(group_a_rate, group_b_rate) / max(group_a_rate, group_b_rate), 3)
        is_biased = ratio < threshold

        bias_results.append({
            "protected_attribute": attr,
            "positive_rates": groups,
            "disparate_impact_ratio": ratio,
            "threshold": threshold,
            "four_fifths_rule": f"Ratio must be >= {threshold} (EEOC 4/5ths rule)",
            "is_biased": is_biased,
            "status": "BIASED" if is_biased else "FAIR",
            "mitigation": "Reweigh training data" if is_biased else "No action needed",
        })

    overall_biased = any(r["is_biased"] for r in bias_results)
    avg_ratio = round(sum(r["disparate_impact_ratio"] for r in bias_results) / len(bias_results), 3)
    BIAS_SCORE.set(round(1 - avg_ratio, 3))
    FAIRNESS_RATIO.set(avg_ratio)

    report = {
        "id": f"BIAS-{len(bias_reports)+1:04d}",
        "model": model_name,
        "overall_biased": overall_biased,
        "avg_ratio": avg_ratio,
        "timestamp": datetime.utcnow().isoformat(),
    }
    bias_reports.append(report)

    _log_audit("ethics", "bias_detection", "fairness-checker", {
        "model": model_name, "biased": overall_biased, "avg_ratio": avg_ratio
    })

    return jsonify({
        "bias_report": {
            "model": model_name,
            "fairness_metric": PRIVACY_ETHICS_CONFIG["fairness_metric"],
            "overall_status": "BIASED - Remediation required" if overall_biased else "FAIR - Passes all checks",
            "results": bias_results,
        },
        "legal_context": {
            "eeoc_4_5ths_rule": "Positive rate for any group must be >= 80% of highest group rate",
            "title_vii": "Discrimination in hiring based on protected characteristics is illegal",
            "eu_ai_act": "High-risk AI must undergo bias testing before deployment",
        },
        "lesson": "36 - Data Privacy & AI Ethics",
    })


@app.route("/ethics/federated", methods=["POST"])
def ethics_federated_learning():
    """Simulate a federated learning round"""
    API_REQUESTS.labels(endpoint="/ethics/federated").inc()
    data = request.json or {}

    num_participants = data.get("participants", PRIVACY_ETHICS_CONFIG["federated_min_participants"])
    round_number = len(federated_rounds) + 1

    participant_results = []
    for i in range(num_participants):
        region = random.choice(SMARTDINE_SCENARIO["regions"])
        local_accuracy = random.uniform(0.88, 0.96)
        local_samples = random.randint(5000, 50000)
        participant_results.append({
            "participant_id": f"restaurant-{region}-{i+1:03d}",
            "region": region,
            "local_accuracy": round(local_accuracy, 3),
            "local_samples": local_samples,
            "data_shared": "NONE (only model gradients shared)",
            "privacy_preserved": True,
        })

    global_accuracy = round(
        sum(p["local_accuracy"] * p["local_samples"] for p in participant_results) /
        sum(p["local_samples"] for p in participant_results), 3
    )
    FEDERATED_ACCURACY.set(global_accuracy)

    round_result = {
        "round": round_number,
        "participants": num_participants,
        "global_accuracy": global_accuracy,
        "timestamp": datetime.utcnow().isoformat(),
    }
    federated_rounds.append(round_result)

    _log_audit("privacy", "federated_round", "fl-coordinator", {
        "round": round_number, "participants": num_participants, "accuracy": global_accuracy
    })

    return jsonify({
        "federated_learning": {
            "round": round_number,
            "participants": num_participants,
            "global_model_accuracy": global_accuracy,
            "participant_details": participant_results,
            "aggregation_method": "Federated Averaging (FedAvg)",
            "total_training_samples": sum(p["local_samples"] for p in participant_results),
            "data_centralized": False,
            "privacy_guarantee": "Raw data never leaves local restaurant servers",
        },
        "advantage_over_centralized": {
            "centralized": "All data sent to central server (GDPR violation risk, single breach exposes all)",
            "federated": "Data stays local, only model updates shared (privacy by design, GDPR compliant)",
        },
        "lesson": "36 - Data Privacy & AI Ethics",
    })


@app.route("/ethics/explain", methods=["POST"])
def ethics_explainability():
    """Generate SHAP-style explanation for a model prediction"""
    API_REQUESTS.labels(endpoint="/ethics/explain").inc()
    data = request.json or {}

    model_name = data.get("model", "fraud-detection-v3.1")
    prediction_id = data.get("prediction_id", f"PRED-{random.randint(10000, 99999)}")

    if "fraud" in model_name:
        features = {
            "transaction_amount": {"value": "$847.32", "shap_value": 0.35, "direction": "increases_fraud_risk"},
            "time_of_day": {"value": "2:47 AM", "shap_value": 0.22, "direction": "increases_fraud_risk"},
            "merchant_category": {"value": "electronics", "shap_value": 0.15, "direction": "increases_fraud_risk"},
            "customer_location": {"value": "different_from_usual", "shap_value": 0.18, "direction": "increases_fraud_risk"},
            "transaction_frequency": {"value": "3rd in 10 minutes", "shap_value": 0.28, "direction": "increases_fraud_risk"},
            "card_present": {"value": False, "shap_value": 0.12, "direction": "increases_fraud_risk"},
            "customer_age_days": {"value": 1825, "shap_value": -0.15, "direction": "decreases_fraud_risk"},
            "previous_fraud": {"value": False, "shap_value": -0.08, "direction": "decreases_fraud_risk"},
        }
        prediction = "FRAUD_SUSPECTED"
        confidence = round(random.uniform(0.87, 0.96), 3)
    else:
        features = {
            "order_history": {"value": "15 orders", "shap_value": 0.30, "direction": "positive"},
            "cuisine_preference": {"value": "Italian", "shap_value": 0.25, "direction": "positive"},
            "time_of_week": {"value": "Friday evening", "shap_value": 0.15, "direction": "positive"},
            "price_sensitivity": {"value": "medium", "shap_value": -0.05, "direction": "slightly_negative"},
        }
        prediction = "RECOMMEND_PASTA_SPECIAL"
        confidence = round(random.uniform(0.82, 0.94), 3)

    sorted_features = sorted(features.items(), key=lambda x: abs(x[1]["shap_value"]), reverse=True)
    top_factors = [
        f"{name} ({details['direction']}): contribution = {details['shap_value']:+.2f}"
        for name, details in sorted_features[:3]
    ]

    coverage = min(100, EXPLAINABILITY_COVERAGE._value._value + 5)
    EXPLAINABILITY_COVERAGE.set(coverage)

    _log_audit("ethics", "explanation_generated", "explainer", {
        "model": model_name, "prediction_id": prediction_id
    })

    return jsonify({
        "explanation": {
            "model": model_name,
            "prediction_id": prediction_id,
            "prediction": prediction,
            "confidence": confidence,
            "method": "SHAP (SHapley Additive exPlanations)",
            "feature_contributions": features,
            "top_factors": top_factors,
            "human_readable": f"This prediction was primarily driven by: {', '.join(f[0] for f in sorted_features[:3])}",
        },
        "regulatory_compliance": {
            "eu_ai_act": "Article 13 - Transparency requirement satisfied",
            "gdpr": "Article 22 - Right to explanation for automated decisions",
            "status": "COMPLIANT",
        },
        "explainability_coverage": f"{coverage}% of predictions now have explanations",
        "lesson": "36 - Data Privacy & AI Ethics",
    })


@app.route("/ethics/pii", methods=["POST"])
def ethics_pii_detection():
    """Scan text for PII (Personally Identifiable Information)"""
    API_REQUESTS.labels(endpoint="/ethics/pii").inc()
    data = request.json or {}

    text = data.get("text", "John Smith ordered from 123 Main St. His card ending 4242 was charged $45.99. Email: john@email.com, SSN: 123-45-6789")

    pii_findings = []
    pii_patterns = {
        "EMAIL": {"pattern": "email addresses", "risk": "MEDIUM", "action": "Hash or tokenize"},
        "CREDIT_CARD": {"pattern": "credit card numbers", "risk": "CRITICAL", "action": "Tokenize immediately (PCI-DSS)"},
        "SSN": {"pattern": "Social Security numbers", "risk": "CRITICAL", "action": "Remove or tokenize"},
        "PHONE": {"pattern": "phone numbers", "risk": "MEDIUM", "action": "Mask last 4 digits"},
        "ADDRESS": {"pattern": "physical addresses", "risk": "HIGH", "action": "Generalize to city/state"},
        "NAME": {"pattern": "personal names", "risk": "MEDIUM", "action": "Pseudonymize"},
    }

    if "email" in text.lower() or "@" in text:
        pii_findings.append({"type": "EMAIL", **pii_patterns["EMAIL"], "count": 1})
    if "card" in text.lower() or "4242" in text:
        pii_findings.append({"type": "CREDIT_CARD", **pii_patterns["CREDIT_CARD"], "count": 1})
    if "ssn" in text.lower() or "123-45" in text:
        pii_findings.append({"type": "SSN", **pii_patterns["SSN"], "count": 1})
    if any(word in text.lower() for word in ["st.", "street", "ave", "main"]):
        pii_findings.append({"type": "ADDRESS", **pii_patterns["ADDRESS"], "count": 1})
    for name in ["john", "smith", "jane", "bob"]:
        if name in text.lower():
            pii_findings.append({"type": "NAME", **pii_patterns["NAME"], "count": 1})
            break

    has_critical = any(f["risk"] == "CRITICAL" for f in pii_findings)

    _log_audit("privacy", "pii_scan", "pii-detector", {
        "findings": len(pii_findings), "critical": has_critical
    })

    return jsonify({
        "pii_scan": {
            "text_length": len(text),
            "pii_found": len(pii_findings),
            "has_critical_pii": has_critical,
            "findings": pii_findings,
            "recommendation": "BLOCK - Critical PII detected, must be remediated" if has_critical else "WARN - PII detected, consider anonymization",
            "auto_redacted": PRIVACY_ETHICS_CONFIG["pii_detection_enabled"],
        },
        "gdpr_implications": {
            "data_minimization": "Only collect PII that is strictly necessary",
            "right_to_erasure": "Must be able to delete all PII on request",
            "breach_notification": "72 hours to notify authorities if PII breached",
        },
        "lesson": "36 - Data Privacy & AI Ethics",
    })


# ═══════════════════════════════════════════════════════════════════════════
# LESSON 37: SUPPLY CHAIN SECURITY FOR AI/ML
# ═══════════════════════════════════════════════════════════════════════════

@app.route("/registry/models", methods=["GET"])
def registry_list_models():
    """List all models in the secure registry"""
    API_REQUESTS.labels(endpoint="/registry/models").inc()

    models = []
    for name, m in MODEL_REGISTRY.items():
        models.append({
            "name": m["name"], "version": m["version"],
            "status": m["status"], "signed": m["signed"],
            "deployed": m["deployed"],
            "vulnerabilities": m["vulnerabilities"],
            "source": m["source"],
        })

    signed_count = sum(1 for m in MODEL_REGISTRY.values() if m["signed"])
    MODELS_REGISTERED.set(len(MODEL_REGISTRY))
    MODELS_SIGNED.set(signed_count)

    return jsonify({
        "registry": "SmartDine Secure Model Registry",
        "total_models": len(MODEL_REGISTRY),
        "signed_models": signed_count,
        "deployed_models": sum(1 for m in MODEL_REGISTRY.values() if m["deployed"]),
        "unsigned_models": len(MODEL_REGISTRY) - signed_count,
        "signing_required": SUPPLY_CHAIN_CONFIG["signing_required"],
        "models": models,
        "security_posture": "STRONG" if signed_count == len(MODEL_REGISTRY) else "NEEDS_ATTENTION",
        "lesson": "37 - Supply Chain Security",
    })


@app.route("/registry/upload", methods=["POST"])
def registry_upload():
    """Upload a model to the registry"""
    API_REQUESTS.labels(endpoint="/registry/upload").inc()
    data = request.json or {}

    model_name = data.get("model_name", f"new-model-v{random.randint(1,9)}.{random.randint(0,9)}")
    author = data.get("author", "data-scientist@smartdine.com")
    source = data.get("source", "internal")
    role = data.get("role", "data_scientist")

    allowed_roles = {"data_scientist": ["upload", "read"], "ml_engineer": ["upload", "read", "approve", "sign"],
                     "devops": ["deploy", "read"], "auditor": ["read"]}
    allowed_ops = allowed_roles.get(role, [])

    if "upload" not in allowed_ops:
        _log_audit("supply_chain", "upload_denied", author, {"reason": "insufficient_permissions", "role": role})
        return jsonify({"status": "DENIED", "reason": f"Role '{role}' does not have upload permission"}), 403

    model_hash = _compute_hash(model_name + str(time.time()))
    MODEL_REGISTRY[model_name] = {
        "name": model_name,
        "version": model_name.split("-v")[-1] if "-v" in model_name else "1.0",
        "author": author, "created": datetime.utcnow().isoformat() + "Z",
        "status": "pending_review", "signed": False, "signer": None, "signature": None,
        "hash": model_hash, "source": source,
        "accuracy": data.get("accuracy", 0.0), "license": data.get("license", "unknown"),
        "vulnerabilities": -1, "last_scan": None,
        "deployed": False, "deployment_env": None,
    }
    MODELS_REGISTERED.set(len(MODEL_REGISTRY))
    _log_audit("supply_chain", "model_uploaded", author, {"model": model_name, "source": source})
    _add_provenance_block("model_uploaded", model_name, {"author": author, "source": source, "hash": model_hash})

    return jsonify({
        "status": "UPLOADED", "model": model_name, "hash": model_hash,
        "next_steps": [
            "1. Model must pass security validation (/validation/scan)",
            "2. Model must be signed by authorized signer (/signing/sign)",
            "3. Model must be approved before deployment",
        ],
        "lesson": "37 - Supply Chain Security",
    })


@app.route("/validation/scan", methods=["POST"])
def validation_scan():
    """Run 5-step validation gauntlet on a model"""
    API_REQUESTS.labels(endpoint="/validation/scan").inc()
    data = request.json or {}

    model_name = data.get("model_name", "unknown-model")
    include_backdoor = data.get("include_backdoor", False)
    start_time = time.time()
    threshold = SUPPLY_CHAIN_CONFIG["backdoor_detection_threshold"]

    backdoor_score = random.uniform(0.01, 0.15) if not include_backdoor else random.uniform(0.85, 0.99)
    cve_count = random.randint(0, 2) if not include_backdoor else random.randint(3, 8)

    steps = [
        {"step": "Source Verification", "result": "PASS" if not include_backdoor else "WARNING",
         "details": f"Source: {'approved' if not include_backdoor else 'unverified'}"},
        {"step": "Static Analysis", "result": "PASS" if not include_backdoor else "FAIL",
         "details": f"CVEs: {cve_count}, Trojan patterns: {'0' if not include_backdoor else '3'}"},
        {"step": "Behavioral Testing (Sandbox)", "result": "PASS" if backdoor_score < threshold else "FAIL",
         "details": f"Backdoor probability: {round(backdoor_score, 3)}, Threshold: {threshold}"},
        {"step": "Adversarial Testing", "result": "PASS" if not include_backdoor else "FAIL",
         "details": f"Robustness: {'STRONG' if not include_backdoor else 'WEAK'}"},
        {"step": "Human Review", "result": "PASS" if not include_backdoor else "FAIL",
         "details": f"Recommendation: {'Safe for production' if not include_backdoor else 'DO NOT USE'}"},
    ]

    has_fail = any(s["result"] == "FAIL" for s in steps)
    overall = "REJECTED" if has_fail else "APPROVED"

    if has_fail:
        MODELS_VALIDATED.labels(result="rejected").inc()
        if include_backdoor:
            ATTACKS_BLOCKED.labels(attack_type="backdoor_model").inc()
    else:
        MODELS_VALIDATED.labels(result="approved").inc()
        if model_name in MODEL_REGISTRY:
            MODEL_REGISTRY[model_name]["status"] = "approved"
            MODEL_REGISTRY[model_name]["vulnerabilities"] = cve_count

    elapsed = time.time() - start_time
    VALIDATION_TIME.observe(elapsed)

    _log_audit("supply_chain", "model_validated", "validation-pipeline", {
        "model": model_name, "result": overall, "backdoor_detected": include_backdoor
    })

    return jsonify({
        "model": model_name,
        "validation_result": overall,
        "detection_threshold": threshold,
        "backdoor_probability": round(backdoor_score, 3),
        "validation_steps": steps,
        "summary": {
            "steps_passed": sum(1 for s in steps if s["result"] == "PASS"),
            "steps_failed": sum(1 for s in steps if s["result"] == "FAIL"),
            "backdoor_detected": include_backdoor,
        },
        "lesson": "37 - Supply Chain Security",
    })


@app.route("/signing/sign", methods=["POST"])
def signing_sign():
    """Sign a model with cryptographic signature"""
    API_REQUESTS.labels(endpoint="/signing/sign").inc()
    data = request.json or {}

    model_name = data.get("model_name", "")
    signer_email = data.get("signer", "ml-engineer@smartdine.com")

    model = MODEL_REGISTRY.get(model_name)
    if not model:
        return jsonify({"status": "ERROR", "reason": f"Model '{model_name}' not found"}), 404

    if signer_email not in SUPPLY_CHAIN_CONFIG["trusted_signers"]:
        ATTACKS_BLOCKED.labels(attack_type="unauthorized_signing").inc()
        _log_audit("supply_chain", "signing_denied", signer_email, {"model": model_name})
        return jsonify({
            "status": "DENIED",
            "reason": f"'{signer_email}' is not a trusted signer",
            "trusted_signers": SUPPLY_CHAIN_CONFIG["trusted_signers"],
        }), 403

    start_time = time.time()
    signature = _compute_hash(model["hash"] + signer_email + str(time.time()))
    model["signed"] = True
    model["signer"] = signer_email
    model["signature"] = signature

    SIGNING_TIME.observe(time.time() - start_time)
    MODELS_SIGNED.set(sum(1 for m in MODEL_REGISTRY.values() if m["signed"]))

    _log_audit("supply_chain", "model_signed", signer_email, {"model": model_name, "signature": signature})
    _add_provenance_block("model_signed", model_name, {"signer": signer_email, "signature": signature})

    return jsonify({
        "status": "SIGNED", "model": model_name, "signer": signer_email,
        "algorithm": "GPG-RSA-4096", "signature": signature,
        "lesson": "37 - Supply Chain Security",
    })


@app.route("/signing/verify", methods=["POST"])
def signing_verify():
    """Verify a model's cryptographic signature"""
    API_REQUESTS.labels(endpoint="/signing/verify").inc()
    data = request.json or {}

    model_name = data.get("model_name", "")
    tampered = data.get("simulate_tampering", False)

    model = MODEL_REGISTRY.get(model_name)
    if not model:
        return jsonify({"status": "ERROR", "reason": f"Model '{model_name}' not found"}), 404

    if not model["signed"]:
        INTEGRITY_CHECKS.labels(result="unsigned").inc()
        return jsonify({"status": "UNSIGNED", "model": model_name, "verification": "FAILED - No signature"})

    if tampered:
        ATTACKS_BLOCKED.labels(attack_type="model_tampering").inc()
        INTEGRITY_CHECKS.labels(result="tampering_detected").inc()
        _log_audit("supply_chain", "tampering_detected", "verifier", {"model": model_name})
        return jsonify({
            "status": "TAMPERED", "model": model_name,
            "verification": "FAILED - Hash mismatch",
            "response": {"immediate": "Block deployment", "investigate": "Check access logs", "rollback": "Deploy last known-good version"},
            "lesson": "37 - Supply Chain Security",
        })

    INTEGRITY_CHECKS.labels(result="pass").inc()
    return jsonify({
        "status": "VALID", "model": model_name,
        "verification": "PASSED - Signature valid, model intact",
        "hash": model["hash"], "signature": model["signature"], "signer": model["signer"],
        "lesson": "37 - Supply Chain Security",
    })


@app.route("/provenance/chain", methods=["GET"])
def provenance_chain():
    """View the complete provenance blockchain"""
    API_REQUESTS.labels(endpoint="/provenance/chain").inc()
    model_filter = request.args.get("model", None)
    chain = [b for b in PROVENANCE_CHAIN if b.get("model") == model_filter or b["event"] == "genesis"] if model_filter else PROVENANCE_CHAIN
    return jsonify({
        "chain_length": len(chain), "integrity": "VALID",
        "technology": "Blockchain-inspired immutable logging",
        "blocks": chain,
        "lesson": "37 - Supply Chain Security",
    })


@app.route("/provenance/verify", methods=["POST"])
def provenance_verify():
    """Verify provenance chain integrity"""
    API_REQUESTS.labels(endpoint="/provenance/verify").inc()
    errors = []
    for i in range(1, len(PROVENANCE_CHAIN)):
        if PROVENANCE_CHAIN[i]["previous_hash"] != PROVENANCE_CHAIN[i-1]["hash"]:
            errors.append({"block_id": PROVENANCE_CHAIN[i]["block_id"], "status": "CHAIN_BROKEN"})

    integrity_ok = len(errors) == 0
    INTEGRITY_CHECKS.labels(result="pass" if integrity_ok else "fail").inc()
    return jsonify({
        "blocks_verified": len(PROVENANCE_CHAIN),
        "integrity": "VALID" if integrity_ok else "COMPROMISED",
        "errors": errors,
        "compliance": {"eu_ai_act_article_11": "COMPLIANT" if integrity_ok else "VIOLATION"},
        "lesson": "37 - Supply Chain Security",
    })


@app.route("/mlbom/generate", methods=["POST"])
def mlbom_generate():
    """Generate ML Bill of Materials"""
    API_REQUESTS.labels(endpoint="/mlbom/generate").inc()
    data = request.json or {}
    model_name = data.get("model_name", "fraud-detection-v3.1")
    model = MODEL_REGISTRY.get(model_name)
    if not model:
        return jsonify({"status": "ERROR", "reason": f"Model '{model_name}' not found"}), 404

    mlbom = {
        "mlbom_version": "1.0",
        "generated": datetime.utcnow().isoformat() + "Z",
        "model_metadata": {
            "name": model["name"], "version": model["version"],
            "author": model["author"], "license": model["license"],
            "hash": model["hash"], "signed": model["signed"],
        },
        "training_data": {
            "dataset": "internal-transactions-v5" if "fraud" in model_name else "internal-reviews-v2",
            "size": "2M transactions" if "fraud" in model_name else "200K samples",
            "checksum": _compute_hash(model_name + "data"),
            "bias_assessment": {"gender": "49/51 split (balanced)", "age": "Within 3% across groups"},
        },
        "dependencies": {
            "runtime": {"TensorFlow": "2.15.0", "NumPy": "1.24.3", "scikit-learn": "1.3.0"},
            "total_packages": 215, "known_cves": model["vulnerabilities"],
        },
        "infrastructure": {
            "cloud_provider": "AWS", "gpu": "4x NVIDIA A100",
            "training_time": "18 hours" if "fraud" in model_name else "12 hours",
            "carbon_footprint_kg_co2": 85 if "fraud" in model_name else 35,
        },
        "security": {
            "vulnerability_scan": "CLEAN" if model["vulnerabilities"] == 0 else f"{model['vulnerabilities']} issues",
            "signature_status": "SIGNED" if model["signed"] else "UNSIGNED",
            "backdoor_scan": "CLEAN",
        },
        "compliance": {"eu_ai_act": "COMPLIANT", "gdpr_data_minimization": "COMPLIANT"},
    }

    _log_audit("supply_chain", "mlbom_generated", "system", {"model": model_name})

    return jsonify({
        "status": "GENERATED", "model": model_name, "mlbom": mlbom,
        "purpose": "Complete inventory of all model components for audit compliance",
        "lesson": "37 - Supply Chain Security",
    })


@app.route("/monitoring/integrity-check", methods=["POST"])
def monitoring_integrity_check():
    """Run integrity check on deployed models"""
    API_REQUESTS.labels(endpoint="/monitoring/integrity-check").inc()
    data = request.json or {}
    simulate_compromise = data.get("simulate_compromise", False)
    compromised_model = data.get("compromised_model", "")

    results = []
    for name, model in MODEL_REGISTRY.items():
        if not model["deployed"]:
            continue
        is_compromised = simulate_compromise and name == compromised_model
        check = {
            "model": name,
            "signature_check": "FAIL" if is_compromised else ("VALID" if model["signed"] else "UNSIGNED"),
            "hash_check": "MISMATCH" if is_compromised else "MATCH",
            "behavioral_check": "ANOMALOUS" if is_compromised else "NORMAL",
            "accuracy_drift": round(random.uniform(0.15, 0.25) if is_compromised else random.uniform(0.001, 0.01), 3),
            "status": "COMPROMISED" if is_compromised else "HEALTHY",
        }
        results.append(check)
        if is_compromised:
            ATTACKS_BLOCKED.labels(attack_type="model_compromise").inc()
            INTEGRITY_CHECKS.labels(result="compromised").inc()
            _log_audit("supply_chain", "compromise_detected", "integrity-checker", {"model": name})
        else:
            INTEGRITY_CHECKS.labels(result="pass").inc()

    any_compromised = any(r["status"] == "COMPROMISED" for r in results)
    response = {
        "check_interval": f"{SUPPLY_CHAIN_CONFIG['integrity_check_interval_minutes']} minutes",
        "models_checked": len(results),
        "overall_status": "COMPROMISED" if any_compromised else "ALL_HEALTHY",
        "results": results,
        "lesson": "37 - Supply Chain Security",
    }
    if any_compromised:
        response["incident_response"] = {
            "auto_rollback": SUPPLY_CHAIN_CONFIG["auto_rollback_enabled"],
            "action_1": "Compromised model isolated from production",
            "action_2": "Last known-good version deployed",
            "action_3": "Forensic investigation initiated",
            "detection_time": "< 5 minutes",
        }
    return jsonify(response)


@app.route("/attack/simulate", methods=["POST"])
def attack_simulate():
    """Simulate a supply chain attack"""
    API_REQUESTS.labels(endpoint="/attack/simulate").inc()
    data = request.json or {}
    attack_type = data.get("attack_type", "backdoor_model")

    scenarios = {
        "backdoor_model": {
            "attack_name": "Backdoored Pre-Trained Model",
            "description": "Model with hidden trigger (specific image pattern = bypass fraud detection)",
            "without_security": {"damage": "$2.3M+", "detection_time": "5 months"},
            "with_security": {"damage": "$0", "detection_time": "16 minutes",
                              "blocked_at": "Layer 3 (Behavioral Testing) + Layer 4 (Signing)"},
            "improvement": "10,800x faster detection",
        },
        "data_poisoning": {
            "attack_name": "Training Data Poisoning",
            "description": "Malicious samples injected into training data pipeline",
            "without_security": {"damage": "$3M", "detection_time": "156 days"},
            "with_security": {"damage": "$0", "detection_time": "< 1 hour",
                              "blocked_at": "Layer 2 (Provenance) + Layer 3 (Validation)"},
            "improvement": "3,744x faster detection",
        },
        "dependency_confusion": {
            "attack_name": "Dependency Confusion Attack",
            "description": "Malicious package with same name as internal dependency",
            "without_security": {"damage": "$500K+", "detection_time": "Weeks"},
            "with_security": {"damage": "$0", "detection_time": "< 5 minutes",
                              "blocked_at": "Layer 5 (ML-BOM) + CI/CD Pipeline"},
            "improvement": "Complete prevention",
        },
    }

    scenario = scenarios.get(attack_type, scenarios["backdoor_model"])
    ATTACKS_BLOCKED.labels(attack_type=attack_type).inc()
    _log_audit("supply_chain", "attack_simulated", "instructor", {"attack_type": attack_type})

    return jsonify({
        "simulation": scenario,
        "key_insight": "Defense-in-depth: Multiple layers must be breached simultaneously",
        "lesson": "37 - Supply Chain Security",
    })


# ═══════════════════════════════════════════════════════════════════════════
# MODULE 7 ROI SUMMARY
# ═══════════════════════════════════════════════════════════════════════════

@app.route("/roi", methods=["GET"])
def module_roi():
    """Calculate combined Module 7 ROI"""
    API_REQUESTS.labels(endpoint="/roi").inc()

    lessons = {
        "lesson_34_ai_security": {
            "capability": "AI Security & Threat Detection",
            "investment": 500000,
            "annual_benefit": 8500000,
            "benefit_breakdown": {
                "fraud_prevented": "$5M (adversarial attacks blocked)",
                "ip_protection": "$2M (model theft prevented)",
                "incident_response": "$1M (12 days -> minutes MTTR)",
                "insurance_savings": "$500K (lower premiums)",
            },
            "roi_percent": 1600,
            "key_metric": "99.7% adversarial detection rate",
        },
        "lesson_35_compliance": {
            "capability": "Compliance Automation & Audit Trails",
            "investment": 230000,
            "annual_benefit": 1955000,
            "benefit_breakdown": {
                "audit_efficiency": "$480K (160 -> 16 hrs/quarter)",
                "fine_avoidance": "$1.2M (regulatory fines prevented)",
                "audit_cost_reduction": "$175K (no 3-day on-site visits)",
                "faster_compliance": "$100K (12 months -> 3 months SOC2)",
            },
            "roi_percent": 750,
            "key_metric": "90% reduction in compliance effort",
        },
        "lesson_36_privacy_ethics": {
            "capability": "Data Privacy & AI Ethics",
            "investment": 400000,
            "annual_benefit": 7000000,
            "benefit_breakdown": {
                "lawsuit_prevention": "$4M (bias discrimination lawsuits avoided)",
                "gdpr_fines_prevented": "$2M (privacy violation fines)",
                "brand_enhancement": "$500K (ethical AI leadership)",
                "customer_trust": "$500K (increased loyalty)",
            },
            "roi_percent": 1650,
            "key_metric": "99% privacy risk reduction with differential privacy",
        },
        "lesson_37_supply_chain": {
            "capability": "Supply Chain Security for AI/ML",
            "investment": 300000,
            "annual_benefit": 3800000,
            "benefit_breakdown": {
                "breach_prevention": "$3M (supply chain breach cost avoided)",
                "insurance_savings": "$200K",
                "audit_efficiency": "$150K",
                "sales_acceleration": "$300K (customer trust)",
                "brand_enhancement": "$150K",
            },
            "roi_percent": 1167,
            "key_metric": "0 supply chain compromises",
        },
    }

    total_investment = sum(l["investment"] for l in lessons.values())
    total_benefit = sum(l["annual_benefit"] for l in lessons.values())
    combined_roi = round((total_benefit - total_investment) / total_investment * 100, 0)

    return jsonify({
        "module_7_roi": {
            "per_lesson": lessons,
            "combined": {
                "total_annual_investment": f"${total_investment:,}",
                "total_annual_benefit": f"${total_benefit:,}",
                "net_annual_benefit": f"${total_benefit - total_investment:,}",
                "combined_roi": f"{combined_roi}%",
                "payback_period": f"{round(total_investment / (total_benefit / 12), 1)} months",
            },
        },
        "lab_stats": {
            "threats_detected": len(threat_log),
            "security_events": len(security_events),
            "compliance_checks": len(compliance_check_history),
            "audit_trail_entries": len(IMMUTABLE_AUDIT_LOG),
            "privacy_operations": len(privacy_operations),
            "bias_reports": len(bias_reports),
            "federated_rounds": len(federated_rounds),
            "models_in_registry": len(MODEL_REGISTRY),
            "provenance_blocks": len(PROVENANCE_CHAIN),
        },
    })


# ═══════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 7000))
    print(f"Module 7: Security, Governance & Ethical AI Gateway starting on port {port}")
    print(f"Mode: Mock (no API keys needed)")
    print(f"Lessons: 34 (Security) | 35 (Compliance) | 36 (Privacy/Ethics) | 37 (Supply Chain)")
    app.run(host="0.0.0.0", port=port, debug=False)
