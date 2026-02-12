#!/usr/bin/env bash
set -euo pipefail

BASE="http://localhost:7000"
PASS=0
FAIL=0

check() {
  local name="$1" url="$2" method="${3:-GET}" body="${4:-}"
  if [ "$method" = "POST" ] && [ -n "$body" ]; then
    resp=$(curl -sf -X POST "$url" -H "Content-Type: application/json" -d "$body" 2>/dev/null) || { echo "FAIL: $name"; ((FAIL++)); return; }
  else
    resp=$(curl -sf "$url" 2>/dev/null) || { echo "FAIL: $name"; ((FAIL++)); return; }
  fi
  echo "PASS: $name"
  ((PASS++))
}

echo "=== Module 7 Smoke Test ==="
echo ""

check "Health" "$BASE/health"
check "Overview" "$BASE/overview"
check "Metrics" "$BASE/metrics"

echo ""
echo "--- Lesson 34: AI Security ---"
check "Security Scan" "$BASE/security/scan" POST '{"input_type":"transaction"}'
check "Security Scan (attack)" "$BASE/security/scan" POST '{"simulate_attack":true}'
check "Security Monitor" "$BASE/security/monitor"
check "Security Incident" "$BASE/security/incident" POST '{"type":"adversarial_attack"}'
check "Threat Summary" "$BASE/security/threats"

echo ""
echo "--- Lesson 35: Compliance ---"
check "Compliance Policies" "$BASE/compliance/policies"
check "Compliance Check" "$BASE/compliance/check" POST '{}'
check "Compliance Check (AI_ACT)" "$BASE/compliance/check" POST '{"regulation":"AI_ACT"}'
check "Audit Trail" "$BASE/compliance/audit"
check "Compliance Report" "$BASE/compliance/report" POST '{"regulation":"GDPR"}'

echo ""
echo "--- Lesson 36: Privacy & Ethics ---"
check "Differential Privacy" "$BASE/ethics/privacy" POST '{"dataset_size":100000}'
check "Bias Detection" "$BASE/ethics/bias" POST '{"model":"fraud-detection-v3.1"}'
check "Federated Learning" "$BASE/ethics/federated" POST '{"participants":5}'
check "Explainability" "$BASE/ethics/explain" POST '{"model":"fraud-detection-v3.1"}'
check "PII Detection" "$BASE/ethics/pii" POST '{"text":"Email: test@test.com SSN: 123-45-6789"}'

echo ""
echo "--- Lesson 37: Supply Chain ---"
check "Registry Models" "$BASE/registry/models"
check "Validation Scan" "$BASE/validation/scan" POST '{"model_name":"demand-forecaster-v4.2"}'
check "Validation (backdoor)" "$BASE/validation/scan" POST '{"model_name":"test","include_backdoor":true}'
check "Sign Model" "$BASE/signing/sign" POST '{"model_name":"demand-forecaster-v4.2","signer":"ml-engineer@smartdine.com"}'
check "Verify Signature" "$BASE/signing/verify" POST '{"model_name":"demand-forecaster-v4.2"}'
check "Provenance Chain" "$BASE/provenance/chain"
check "Provenance Verify" "$BASE/provenance/verify" POST '{}'
check "ML-BOM Generate" "$BASE/mlbom/generate" POST '{"model_name":"fraud-detection-v3.1"}'
check "Integrity Check" "$BASE/monitoring/integrity-check" POST '{}'
check "Attack Simulate" "$BASE/attack/simulate" POST '{"attack_type":"backdoor_model"}'

echo ""
echo "--- Module ROI ---"
check "ROI Summary" "$BASE/roi"

echo ""
echo "=== Results: $PASS passed, $FAIL failed ==="
[ "$FAIL" -eq 0 ] && echo "All tests passed!" || exit 1
