import base64
import hashlib
import hmac
import os
import sys
import joblib
import numpy as np

from flask import Flask, jsonify, request
from features import extract_features
from whitelist import build_whitelist, check_whitelist, load_whitelist

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
RF_MODEL_PATH = os.path.join(BASE_DIR, 'random_forest.pkl')
NGRAM_MODEL_PATH = os.path.join(BASE_DIR, 'ngram_model.pkl')
NGRAM_VECTORIZER_PATH = os.path.join(BASE_DIR, 'ngram_vectorizer.pkl')

# ── Load API key from environment (fail-closed: empty key => all requests 401) ──
API_KEY = os.environ.get('SMART_IDS_API_KEY', '').strip()
ALLOW_NO_AUTH = os.environ.get('SMART_IDS_ALLOW_NO_AUTH', '').strip() == '1'
if not API_KEY and not ALLOW_NO_AUTH:
    print("Smart-IDS ML: SMART_IDS_API_KEY is not set. All requests will be rejected with 401.",
          file=sys.stderr)
    print("Smart-IDS ML: Set SMART_IDS_API_KEY=<key> or SMART_IDS_ALLOW_NO_AUTH=1 for dev.",
          file=sys.stderr)

# ── Load models ──
rf_model = None
ngram_model = None
ngram_vectorizer = None

try:
    rf_model = joblib.load(RF_MODEL_PATH)
    print(f"Loaded RF model from {RF_MODEL_PATH}")
except Exception as e:
    print(f"Warning: Could not load RF model ({e}).")

try:
    ngram_model = joblib.load(NGRAM_MODEL_PATH)
    ngram_vectorizer = joblib.load(NGRAM_VECTORIZER_PATH)
    print(f"Loaded N-gram model from {NGRAM_MODEL_PATH}")
except Exception as e:
    print(f"Warning: Could not load N-gram model ({e}).")

# ── Bootstrap WordPress core whitelist if not yet built ──
try:
    if not load_whitelist():
        print("Smart-IDS ML: WP core whitelist empty — bootstrapping from api.wordpress.org…")
        build_whitelist()
except Exception as e:
    print(f"Warning: whitelist bootstrap failed ({e}).")

# ── 15 Dangerous Chain Patterns ──
DANGEROUS_CHAINS = [
    r'eval\s*\(\s*base64_decode',
    r'eval\s*\(\s*gzuncompress',
    r'base64_decode\s*\(\s*str_rot13',
    r'eval\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)',
    r'system\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)',
    r'exec\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)',
    r'shell_exec\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)',
    r'passthru\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)',
    r'preg_replace\s*\(\s*["\']\s*/.*/e\s*["\']',
    r'call_user_func\s*\(\s*base64_decode',
    r'call_user_func_array\s*\(\s*base64_decode',
    r'create_function\s*\(.*eval',
    r'assert\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)',
    r'file_put_contents\s*\(\s*.*\$_(GET|POST|REQUEST|COOKIE)',
    r'include\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)',
]


def _check_auth():
    """Validate X-Smart-IDS-Key header. Fail-closed: empty API_KEY => 401."""
    if ALLOW_NO_AUTH and not API_KEY:
        return None
    received = request.headers.get('X-Smart-IDS-Key', '')
    if not API_KEY or not hmac.compare_digest(received, API_KEY):
        return jsonify({"error": "Unauthorized. Invalid or missing X-Smart-IDS-Key header."}), 401
    return None


# MUST match FEATURE_ORDER in train_model.py exactly. The pickled RF expects 58.
FEATURE_ORDER = [
    'global_entropy', 'max_window_entropy', 'std_window_entropy',
    'avg_var_length', 'short_var_ratio', 'var_density',
    'dangerous_chains_count', 'suppressor_count', 'suppressor_density',
    'weighted_risk_score',
    'eval_count', 'shell_exec_count', 'system_count', 'exec_count', 'passthru_count',
    'base64_decode_count', 'gzuncompress_count', 'str_rot13_count',
    'file_get_contents_count', 'fopen_count', 'include_count', 'require_count',
    'goto_count', 'label_count', 'goto_density',
    'hex_string_count', 'hex_unique_patterns', 'hex_density',
    'has_deep_obfuscation',
    'chr_arithmetic_depth', 'local_file_read_eval', 'php_wrapper_count',
    'dangerous_var_assignment_count', 'local_file_read_count',
    'eval_node_density', 'shell_exec_node_density', 'dynamic_call_density',
    'include_node_density', 'require_node_density', 'call_user_func_density',
    'variable_function_call_count', 'array_function_call_count',
    'function_definition_count', 'class_definition_count',
    'conditional_density', 'loop_density', 'string_concat_density',
    'base64_node_density',
    'has_plugin_header', 'has_theme_header',
    'wp_action_count', 'wp_filter_count', 'wp_hook_density',
    'wp_function_count', 'wp_constant_count', 'wp_textdomain_count',
    'wp_nonce_count', 'wpdb_call_count',
]


def _feature_vector(features: dict) -> np.ndarray:
    """Convert feature dict to 58-dim numpy vector for RF model."""
    return np.array([[float(features.get(k, 0.0)) for k in FEATURE_ORDER]])


def classify(content: str) -> dict:
    """Triple-check pipeline: whitelist → chains → ensemble ML."""

    # 1. Whitelist Check
    wl_result = check_whitelist(content)
    if wl_result.get('matched'):
        return {
            "status": "benign",
            "confidence": 1.0,
            "rf_score": 0.0,
            "ng_score": 0.0,
            "reason": f"HYBRID ENGINE: File matches WordPress Core {wl_result.get('version')} signature ({wl_result.get('file')}).",
        }

    # 2. Chain Detector
    chain_hits = 0
    for chain in DANGEROUS_CHAINS:
        import re
        if re.search(chain, content, re.IGNORECASE):
            chain_hits += 1

    if chain_hits > 0:
        return {
            "status": "malicious",
            "confidence": 0.99,
            "rf_score": 0.99,
            "ng_score": 0.99,
            "reason": f"HYBRID ENGINE: Detected {chain_hits} highly dangerous function chain(s).",
        }

    # 3. Ensemble ML
    features = extract_features(content)
    fv = _feature_vector(features)

    rf_proba = 0.5
    ng_proba = 0.5

    if rf_model is not None:
        rf_proba = float(rf_model.predict_proba(fv)[0][1])

    if ngram_model is not None and ngram_vectorizer is not None:
        ng_fv = ngram_vectorizer.transform([content])
        ng_proba = float(ngram_model.predict_proba(ng_fv)[0][1])

    # Ensemble weighted 0.6 RF + 0.4 N-gram
    ensemble_proba = 0.6 * rf_proba + 0.4 * ng_proba
    pred = 1 if ensemble_proba >= 0.5 else 0
    confidence = max(ensemble_proba, 1.0 - ensemble_proba)

    if pred == 1:
        reasons = []
        if features["max_window_entropy"] > 5.7:
            reasons.append("High local entropy spikes.")
        if features["avg_var_length"] < 3:
            reasons.append("Randomly generated variable names detected.")
        if features["suppressor_density"] > 0.01:
            reasons.append("High density of error suppressors (@).")
        if features["dangerous_var_assignment_count"] > 0:
            reasons.append("Dangerous variable assignments found.")
        if features["has_deep_obfuscation"]:
            reasons.append("Deep obfuscation patterns detected.")

        return {
            "status": "malicious",
            "confidence": round(confidence, 4),
            "rf_score": round(rf_proba, 4),
            "ng_score": round(ng_proba, 4),
            "reason": "ML ENGINE: " + (" ".join(reasons) if reasons else "Structural anomaly detected."),
        }

    return {
        "status": "benign",
        "confidence": round(confidence, 4),
        "rf_score": round(rf_proba, 4),
        "ng_score": round(ng_proba, 4),
        "reason": "ML ENGINE: File appears consistent with safe programming patterns.",
    }


@app.get("/health")
def health() -> tuple:
    wl = load_whitelist()
    return jsonify({
        "status": "ok",
        "rf_loaded": rf_model is not None,
        "ngram_loaded": ngram_model is not None,
        "auth_enabled": bool(API_KEY),
        "feature_count": len(FEATURE_ORDER),
        "whitelist_loaded": bool(wl),
        "whitelist_size": len(wl) if wl else 0,
    }), 200


@app.get("/metrics")
def metrics() -> tuple:
    """Return training/holdout metrics if the most recent train run wrote them."""
    auth_err = _check_auth()
    if auth_err:
        return auth_err
    metrics_path = os.path.join(BASE_DIR, 'metrics.json')
    if not os.path.exists(metrics_path):
        return jsonify({"status": "no_metrics", "message": "metrics.json not found — re-run train_model.py"}), 404
    try:
        import json
        with open(metrics_path, 'r', encoding='utf-8') as f:
            return jsonify(json.load(f)), 200
    except Exception as e:
        return jsonify({"status": "error", "message": str(e)}), 500


@app.post("/analyze")
def analyze() -> tuple:
    auth_err = _check_auth()
    if auth_err:
        return auth_err

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Invalid JSON payload."}), 400

    file_content_b64 = payload.get("file_content")
    if not isinstance(file_content_b64, str) or not file_content_b64.strip():
        return jsonify({"error": "file_content (base64) is required."}), 400

    try:
        decoded_bytes = base64.b64decode(file_content_b64, validate=True)
        decoded_content = decoded_bytes.decode("utf-8", errors="replace")
    except Exception:
        return jsonify({"error": "Decoding failure."}), 400

    features = extract_features(decoded_content)
    classification = classify(decoded_content)

    return jsonify({
        "features": features,
        "classification": classification,
        "rf_score": classification.get("rf_score", 0.0),
        "ng_score": classification.get("ng_score", 0.0),
    }), 200


@app.post("/whitelist/build")
def whitelist_build() -> tuple:
    auth_err = _check_auth()
    if auth_err:
        return auth_err

    versions = request.get_json(silent=True)
    if isinstance(versions, list) and all(isinstance(v, str) for v in versions):
        result = build_whitelist(versions)
    else:
        result = build_whitelist()

    return jsonify({
        "status": "ok",
        "entries": len(result),
    }), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
