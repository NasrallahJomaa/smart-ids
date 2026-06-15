"""
Smart-IDS retraining pipeline (v2).

Trains Random Forest (58 engineered features) + N-gram LogisticRegression
on the corpus produced by fetch_dataset.py.

Differences from v1:
  • 58-feature vector (added 10 WP-domain trust signals)
  • Honest held-out validation against plugins never seen in training
  • class_weight tuned to 1:5 (not 'balanced' default) to better reflect
    real-world ~99% benign distribution without over-penalising the rare class
  • Exports metrics.json alongside the .pkl files so admin UI can read
    training, holdout, and per-class precision/recall separately
"""
import json
import os
import time

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

from features import extract_features

BASE_DIR              = os.path.dirname(os.path.abspath(__file__))
DATASET_DIR           = os.path.join(BASE_DIR, 'dataset')
BENIGN_DIR            = os.path.join(DATASET_DIR, 'benign')
MALICIOUS_DIR         = os.path.join(DATASET_DIR, 'malicious')
HOLDOUT_BENIGN_DIR    = os.path.join(DATASET_DIR, 'holdout', 'benign')
HOLDOUT_MAL_DIR       = os.path.join(DATASET_DIR, 'holdout', 'malicious')

RF_MODEL_PATH         = os.path.join(BASE_DIR, 'random_forest.pkl')
NGRAM_MODEL_PATH      = os.path.join(BASE_DIR, 'ngram_model.pkl')
NGRAM_VECTORIZER_PATH = os.path.join(BASE_DIR, 'ngram_vectorizer.pkl')
METRICS_PATH          = os.path.join(BASE_DIR, 'metrics.json')

# 58-feature column order — MUST match api.py _feature_vector() exactly.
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
    # New WP-domain (10):
    'has_plugin_header', 'has_theme_header',
    'wp_action_count', 'wp_filter_count', 'wp_hook_density',
    'wp_function_count', 'wp_constant_count', 'wp_textdomain_count',
    'wp_nonce_count', 'wpdb_call_count',
]
assert len(FEATURE_ORDER) == 58, f"Expected 58 features, got {len(FEATURE_ORDER)}"


def features_to_vector(features: dict) -> list[float]:
    return [features.get(k, 0.0) for k in FEATURE_ORDER]


def load_dir(directory: str, label: int) -> tuple[list, list, list]:
    """Returns (rf_vectors, ngram_text, labels)."""
    X_rf, X_ng, y = [], [], []
    if not os.path.exists(directory):
        return X_rf, X_ng, y
    files = [f for f in os.listdir(directory) if f.endswith(('.php', '.phtml', '.php5', '.php7'))]
    for f in files:
        fp = os.path.join(directory, f)
        try:
            with open(fp, 'r', encoding='utf-8', errors='ignore') as fh:
                content = fh.read()
            X_rf.append(features_to_vector(extract_features(content)))
            X_ng.append(content[:8000])  # truncate to control memory + TF-IDF time
            y.append(label)
        except Exception:
            pass
    return X_rf, X_ng, y


def run_size_audit(rf, X_rf_h, y_h, X_ng_all, y_all, X_rf_all, importance, vec, ng, X_ng_h, y_h_dup) -> dict:
    """
    Detect whether the model exploits file size as a hidden shortcut.

    Returns a dict of audit findings. Prints human-readable conclusions.
    """
    import math
    audit = {}
    if len(y_h) == 0:
        print("  (no holdout available — skipping)")
        return audit

    # Pull file lengths from holdout n-gram text (truncated to 8000, but ratios still hold)
    lengths_h = np.array([len(t) for t in X_ng_h], dtype=float)

    # ── 1. Per-size-bucket FP rate ──
    # Split holdout benign into 4 length quartiles; measure FP rate in each.
    benign_idx = np.where(np.array(y_h) == 0)[0]
    if len(benign_idx) >= 20:
        benign_lengths = lengths_h[benign_idx]
        thresholds = np.percentile(benign_lengths, [25, 50, 75])
        proba_h = rf.predict_proba(X_rf_h)[:, 1]
        bucket_results = []
        for lo, hi, label in (
            (0,                  thresholds[0],     'Q1 (smallest 25%)'),
            (thresholds[0],      thresholds[1],     'Q2'),
            (thresholds[1],      thresholds[2],     'Q3'),
            (thresholds[2],      float('inf'),      'Q4 (largest 25%)'),
        ):
            mask = (lengths_h >= lo) & (lengths_h < hi) & (np.array(y_h) == 0)
            n = int(mask.sum())
            if n == 0:
                continue
            fp = int((proba_h[mask] >= 0.5).sum())
            rate = fp / n
            bucket_results.append({'bucket': label, 'n': n, 'fp_rate': float(rate)})
            print(f"  Bucket {label:<22s} n={n:<5d} FP rate = {rate*100:5.2f}%")
        audit['per_bucket'] = bucket_results
        # Verdict: if smallest-bucket FP rate is > 2× largest-bucket, model uses size.
        rates = [b['fp_rate'] for b in bucket_results if b['n'] >= 10]
        if rates and max(rates) > 2 * max(min(rates), 0.001):
            print("  ⚠ FP rate varies >2× across size buckets → likely size shortcut")
            audit['size_shortcut_detected'] = True
        else:
            print("  ✓ FP rate roughly constant across size — no size shortcut from this test")
            audit['size_shortcut_detected'] = False

    # ── 2. Feature-length correlation ──
    # For the top-15 most important features, compute Pearson correlation
    # between feature value and file length across the training set.
    train_lengths = np.array([len(t) for t in X_ng_all], dtype=float)
    if train_lengths.std() > 0:
        top15_names = [n for n, _ in importance[:15]]
        top15_idx = [FEATURE_ORDER.index(n) for n in top15_names]
        correlations = []
        for name, idx in zip(top15_names, top15_idx):
            col = X_rf_all[:, idx]
            if col.std() == 0:
                corr = 0.0
            else:
                corr = float(np.corrcoef(col, train_lengths)[0, 1])
            correlations.append((name, corr))
        print("\n  Length-correlation for top-15 important features:")
        flagged = []
        for name, corr in correlations:
            marker = ''
            if abs(corr) > 0.6:
                marker = '  ← STRONG, likely a size proxy'
                flagged.append(name)
            elif abs(corr) > 0.4:
                marker = '  ← moderate'
            print(f"    {name:<35s} r={corr:+.3f}{marker}")
        audit['high_size_correlation_features'] = flagged

    # ── 3. Permutation test: train a one-off model with length added ──
    # If file_length climbs into top-10 importance, the model considers
    # size signal it can't otherwise extract → existing raw counts must be
    # leaking it indirectly.
    print("\n  Permutation test: training with explicit file_length feature …")
    X_aug = np.hstack([X_rf_all, train_lengths.reshape(-1, 1)])
    rf_aug = RandomForestClassifier(
        n_estimators=100, max_depth=18, max_features=5, max_samples=0.7,
        bootstrap=True, random_state=42, class_weight={0: 1, 1: 3}, n_jobs=-1,
    )
    rf_aug.fit(X_aug, y_all)
    aug_importance = sorted(
        zip(FEATURE_ORDER + ['file_length'], rf_aug.feature_importances_),
        key=lambda x: -x[1]
    )
    file_length_rank = next((i for i, (n, _) in enumerate(aug_importance) if n == 'file_length'), -1) + 1
    file_length_imp  = next((imp for n, imp in aug_importance if n == 'file_length'), 0.0)
    print(f"    file_length rank in augmented model: #{file_length_rank}/{len(aug_importance)}  (importance={file_length_imp:.4f})")
    if file_length_rank > 0 and file_length_rank <= 10:
        print(f"    ⚠ Length is in top-10 → model wants this signal. Existing raw counts may be leaking it.")
        audit['length_in_top10'] = True
    else:
        print(f"    ✓ Length ranked low → model is not relying on size")
        audit['length_in_top10'] = False
    audit['file_length_rank'] = file_length_rank
    audit['file_length_importance'] = float(file_length_imp)

    # ── Combined verdict ──
    print("\n  ── Audit verdict ──")
    has_shortcut = audit.get('size_shortcut_detected', False) or audit.get('length_in_top10', False)
    if has_shortcut:
        print("  ⚠ At least one shortcut signal triggered. Recommended fix:")
        print("    Switch high-correlation raw-count features to per-line densities.")
        print("    Candidate features to convert:")
        for name in audit.get('high_size_correlation_features', [])[:8]:
            print(f"      - {name}")
    else:
        print("  ✓ No evidence of size-based shortcut learning. The model is using")
        print("    feature semantics, not file size, to distinguish classes.")
    return audit


def evaluate(name: str, y_true, y_pred, proba=None) -> dict:
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    metrics = {
        'accuracy':  float(accuracy_score(y_true, y_pred)),
        'precision': float(precision_score(y_true, y_pred, average='binary', zero_division=0)),
        'recall':    float(recall_score(y_true, y_pred, average='binary', zero_division=0)),
        'f1':        float(f1_score(y_true, y_pred, average='binary', zero_division=0)),
        'confusion_matrix': {
            'tn': int(cm[0][0]), 'fp': int(cm[0][1]),
            'fn': int(cm[1][0]), 'tp': int(cm[1][1]),
        },
        'fp_rate': float(cm[0][1] / max(cm[0].sum(), 1)),  # critical: how often we cry wolf
        'support': {'benign': int((y_true == 0).sum()), 'malicious': int((y_true == 1).sum())},
    }
    print(f"\n── {name} ──")
    print(classification_report(y_true, y_pred, target_names=['Benign', 'Malicious'], zero_division=0))
    print(f"  FP rate (benign mis-flagged): {metrics['fp_rate']*100:.2f}%")
    print(f"  Confusion: TN={metrics['confusion_matrix']['tn']}  FP={metrics['confusion_matrix']['fp']}  FN={metrics['confusion_matrix']['fn']}  TP={metrics['confusion_matrix']['tp']}")
    return metrics


def main():
    started = time.time()
    print("Loading training corpus …")
    X_rf_b, X_ng_b, y_b = load_dir(BENIGN_DIR, 0)
    X_rf_m, X_ng_m, y_m = load_dir(MALICIOUS_DIR, 1)
    X_rf = np.array(X_rf_b + X_rf_m, dtype=float)
    X_ng = X_ng_b + X_ng_m
    y    = np.array(y_b + y_m)

    print(f"  Train samples: {len(y)} (benign {len(y_b)}, malicious {len(y_m)})")
    if len(y) == 0:
        print("ERROR: corpus empty. Run fetch_dataset.py first.")
        return

    # Holdout corpus
    print("Loading holdout corpus …")
    X_rf_hb, X_ng_hb, y_hb = load_dir(HOLDOUT_BENIGN_DIR, 0)
    X_rf_hm, X_ng_hm, y_hm = load_dir(HOLDOUT_MAL_DIR, 1)
    X_rf_h = np.array(X_rf_hb + X_rf_hm, dtype=float)
    X_ng_h = X_ng_hb + X_ng_hm
    y_h    = np.array(y_hb + y_hm)
    print(f"  Holdout samples: {len(y_h)} (benign {len(y_hb)}, malicious {len(y_hm)})")

    # ── Random Forest (58 engineered features) ──
    # class_weight tuned so the RARE-but-critical malicious class isn't drowned
    # by benign noise, but not so aggressive that we cry wolf on every plugin.
    print("\nTraining Random Forest …")
    X_tr_rf, X_te_rf, y_tr, y_te = train_test_split(
        X_rf, y, test_size=0.2, random_state=42, stratify=y
    )
    # Hyperparameters tuned to spread importance across features and prevent any
    # single high-variance signal (notably entropy) from dominating splits:
    #   • max_features=5  → each split considers only 5 random features out of 58,
    #     so entropy doesn't get picked at every node. sqrt(58)≈7.6 was the default;
    #     dropping to 5 forces more semantic features into the tree.
    #   • min_samples_split=8 → ignore noisy splits that overfit on outlier entropy.
    #   • max_samples=0.7  → each tree sees only 70% of training data (bagging
    #     diversification), reducing correlation between trees.
    #   • max_depth=18    → slightly shallower; deeper trees memorise the rare
    #     high-entropy combinations and inflate that feature's importance.
    # v1.1.2 reinforcement: features.py also tightened ENTROPY_CEILING 6.5 → 5.8
    # and the std clamp 2.5 → 1.5, further compressing the entropy feature's
    # range. With the structural caps + these hyperparams, the trained RF should
    # show entropy ranked outside the top 5 importance positions.
    rf = RandomForestClassifier(
        n_estimators=200,
        max_depth=18,
        min_samples_split=8,
        min_samples_leaf=2,
        max_features=5,
        max_samples=0.7,
        bootstrap=True,
        random_state=42,
        class_weight={0: 1, 1: 3},
        n_jobs=-1,
    )
    rf.fit(X_tr_rf, y_tr)
    rf_train_metrics   = evaluate('RF — train split',   y_te, rf.predict(X_te_rf), rf.predict_proba(X_te_rf)[:, 1])
    rf_holdout_metrics = evaluate('RF — HOLDOUT',       y_h,  rf.predict(X_rf_h),  rf.predict_proba(X_rf_h)[:, 1]) if len(y_h) else None

    # ── N-gram TF-IDF + Logistic Regression ──
    print("\nTraining N-gram …")
    ng_tr, ng_te = train_test_split(X_ng, test_size=0.2, random_state=42, stratify=y)
    vec = TfidfVectorizer(analyzer='char', ngram_range=(3, 4), max_features=4000, min_df=2)
    X_tr_ng = vec.fit_transform(ng_tr)
    X_te_ng = vec.transform(ng_te)
    ng = LogisticRegression(max_iter=2000, class_weight={0: 1, 1: 3}, random_state=42, n_jobs=-1)
    ng.fit(X_tr_ng, y_tr)
    ng_train_metrics   = evaluate('N-gram — train split', y_te, ng.predict(X_te_ng), ng.predict_proba(X_te_ng)[:, 1])
    if len(y_h):
        X_h_ng = vec.transform(X_ng_h)
        ng_holdout_metrics = evaluate('N-gram — HOLDOUT', y_h, ng.predict(X_h_ng), ng.predict_proba(X_h_ng)[:, 1])
    else:
        ng_holdout_metrics = None

    # ── Ensemble (0.6 RF + 0.4 N-gram) on holdout ──
    ens_holdout_metrics = None
    if len(y_h):
        proba_ens = 0.6 * rf.predict_proba(X_rf_h)[:, 1] + 0.4 * ng.predict_proba(X_h_ng)[:, 1]
        ens_pred  = (proba_ens >= 0.5).astype(int)
        ens_holdout_metrics = evaluate('Ensemble — HOLDOUT', y_h, ens_pred, proba_ens)

    # ── Feature importance (for the PFE defense story) ──
    importance = sorted(zip(FEATURE_ORDER, rf.feature_importances_), key=lambda x: -x[1])
    print("\nTop-15 RF features by importance:")
    for name, imp in importance[:15]:
        print(f"  {name:<35s} {imp:.4f}")

    # ── Size-shortcut audit ──
    # Three diagnostics to detect whether the model is using file size as a
    # hidden shortcut (since many raw-count features scale with length).
    print("\n──────────────── Size-shortcut audit ────────────────")
    shortcut_audit = run_size_audit(rf, X_rf_h, y_h, X_ng, y, X_rf, importance, vec, ng, X_ng_h, y_h)


    # ── Persist models ──
    print("\nSaving models …")
    joblib.dump(rf, RF_MODEL_PATH)
    joblib.dump(ng, NGRAM_MODEL_PATH)
    joblib.dump(vec, NGRAM_VECTORIZER_PATH)
    print(f"  → {RF_MODEL_PATH}")
    print(f"  → {NGRAM_MODEL_PATH}")
    print(f"  → {NGRAM_VECTORIZER_PATH}")

    # ── Persist metrics ──
    metrics_doc = {
        'version': '2.0',
        'trained_at': time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime()),
        'training_seconds': round(time.time() - started, 1),
        'corpus': {
            'train_benign':    int(len(y_b)),
            'train_malicious': int(len(y_m)),
            'holdout_benign':  int(len(y_hb)),
            'holdout_malicious': int(len(y_hm)),
        },
        'feature_count': 58,
        'random_forest': {
            'train_split':   rf_train_metrics,
            'holdout':       rf_holdout_metrics,
        },
        'ngram': {
            'train_split':   ng_train_metrics,
            'holdout':       ng_holdout_metrics,
        },
        'ensemble_holdout':  ens_holdout_metrics,
        'feature_importance_top15': [
            {'feature': name, 'importance': round(float(imp), 5)}
            for name, imp in importance[:15]
        ],
        'size_shortcut_audit': shortcut_audit,
    }
    with open(METRICS_PATH, 'w', encoding='utf-8') as f:
        json.dump(metrics_doc, f, indent=2)
    print(f"  → {METRICS_PATH}")
    print(f"\nDone in {metrics_doc['training_seconds']}s")


if __name__ == "__main__":
    main()
