# Smart-IDS — Retraining procedure (v2 → 58 features)

Run these on the **host** (your Kali shell), not inside the container.

## 0. Prerequisites

```bash
cd /home/nasrallah/PFE-Smart-IDS-project/smart-ids/ml-engine
pip install -r requirements.txt   # scikit-learn, joblib, numpy, flask, gunicorn, tree-sitter, tree-sitter-php, requests
```

Need at least ~3 GB free disk for the temporary corpus, and a working `git` for the webshell clones.

## 1. Build the corpus (~10-30 minutes, network-bound)

```bash
python3 fetch_dataset.py
```

What it does:
- Wipes `dataset/benign/`, `dataset/malicious/`, `dataset/holdout/`
- Downloads WP core + ~30 popular plugins + ~10 themes → `dataset/benign/`
- Clones 8 webshell repos → `dataset/malicious/`
- Reserves 5 plugins as `dataset/holdout/benign/` (never used in training)
- Reserves ~10% of real webshells as `dataset/holdout/malicious/`
- Synthesizes 1500 infected files with **varied infection ratios** (subtle → heavy)

Expected output at the end:
```
──────────────── Corpus summary ────────────────
  benign/         ~15000
  malicious/      ~ 2500
  holdout/benign  ~ 1500
  holdout/mal     ~  100
────────────────────────────────────────────────
```

If some plugin slugs 404 (wordpress.org occasionally renames), the script keeps going. Total numbers can vary ±20%.

## 2. Train (~3-10 minutes, CPU-bound)

```bash
python3 train_model.py
```

What it prints:
1. Corpus load progress
2. RF — train split — confusion matrix + precision/recall/F1 + **FP rate**
3. RF — HOLDOUT — same, against plugins the model has never seen
4. N-gram — train split + holdout
5. Ensemble — holdout (the actual production behaviour: 0.6 RF + 0.4 N-gram)
6. **Top-15 feature importances** — useful for the PFE defense narrative
7. Saves `random_forest.pkl`, `ngram_model.pkl`, `ngram_vectorizer.pkl`, `metrics.json`

Watch the **HOLDOUT FP rate** specifically — that's the honest number. If it's > 1%, the model will still over-block real plugins. The training-split FP rate is always optimistic (same distribution as training data).

## 3. Deploy the new models to the running container

The four files to ship:
- `random_forest.pkl`
- `ngram_model.pkl`
- `ngram_vectorizer.pkl`
- `metrics.json` (new in v2)

```bash
cd ~/Desktop/smart-ids-stack

# Verify the new model loads cleanly locally
docker compose cp \
  /home/nasrallah/PFE-Smart-IDS-project/smart-ids/ml-engine/random_forest.pkl \
  ml-engine:/app/random_forest.pkl
docker compose cp \
  /home/nasrallah/PFE-Smart-IDS-project/smart-ids/ml-engine/ngram_model.pkl \
  ml-engine:/app/ngram_model.pkl
docker compose cp \
  /home/nasrallah/PFE-Smart-IDS-project/smart-ids/ml-engine/ngram_vectorizer.pkl \
  ml-engine:/app/ngram_vectorizer.pkl
docker compose cp \
  /home/nasrallah/PFE-Smart-IDS-project/smart-ids/ml-engine/metrics.json \
  ml-engine:/app/metrics.json

# Restart so Flask/Gunicorn reloads the pickled models
docker compose restart ml-engine
```

If you bind-mounted `./ml-engine:/app` in compose (recommended for dev — same pattern as the plugin source), skip the `docker cp` and just `docker compose restart ml-engine`.

## 4. Verify

```bash
# Health endpoint should now report feature_count=58
docker compose exec ml-engine curl -s \
  -H "X-Smart-IDS-Key: $(docker compose exec -T ml-engine printenv SMART_IDS_API_KEY)" \
  http://localhost:5000/health | python3 -m json.tool

# New: read the training metrics
docker compose exec ml-engine curl -s \
  -H "X-Smart-IDS-Key: $(docker compose exec -T ml-engine printenv SMART_IDS_API_KEY)" \
  http://localhost:5000/metrics | python3 -m json.tool | head -60
```

You should see:
- `"feature_count": 58`
- `metrics.json` with `random_forest.holdout.fp_rate` showing real-world performance

## 5. Smoke-test against real files

```bash
# Encode an Elementor plugin file (should now score LOW)
ELEMENTOR_FILE=$(docker compose exec -T wordpress bash -c "find /var/www/html/wp-content/plugins/elementor -name '*.php' | head -1")
docker compose exec wordpress bash -c "base64 -w0 $ELEMENTOR_FILE" | \
  docker compose exec -T ml-engine curl -s -X POST \
    -H "Content-Type: application/json" \
    -H "X-Smart-IDS-Key: $(docker compose exec -T ml-engine printenv SMART_IDS_API_KEY)" \
    -d "{\"file_content\": \"$(cat)\", \"file_path\": \"elementor.php\"}" \
    http://localhost:5000/analyze | python3 -m json.tool
```

Look for:
- `"status": "benign"` (was likely "malicious" pre-retrain on Elementor)
- `rf_score` < 0.30
- `ng_score` < 0.30

Test a known webshell — should still flag as malicious:

```bash
docker compose exec ml-engine bash -c "echo '<?php @eval(\$_POST[\"x\"]); ?>' | base64 -w0" | \
  docker compose exec -T ml-engine curl -s -X POST \
    -H "Content-Type: application/json" \
    -H "X-Smart-IDS-Key: $(docker compose exec -T ml-engine printenv SMART_IDS_API_KEY)" \
    -d "{\"file_content\": \"$(cat)\", \"file_path\": \"shell.php\"}" \
    http://localhost:5000/analyze | python3 -m json.tool
```

Should be `malicious`, `rf_score > 0.85`, `ng_score > 0.85`.

## 6. Re-baseline FIM with the new models

The old `wp_demcosids_fim_hashes` table contains hashes computed against the file content (not the model). But the **verdict cache** (`wp_demcosids_verdict_cache`) may have stale verdicts that were rendered by the old model. Purge it once after retrain:

```bash
docker compose exec db mariadb -u root -proot sihjohdem_test -e "
  TRUNCATE TABLE wp_demcosids_verdict_cache;
"
docker compose exec wordpress php -r "
  define('WP_USE_THEMES', false);
  \$_SERVER['HTTP_HOST'] = 'localhost';
  require '/var/www/html/wp-load.php';
  Smart_IDS::instance()->get_interceptor()->sync_verdict_cache_json();
"
```

This forces every file to be re-evaluated by the new model on next access. Stale Elementor-is-malicious verdicts go away.

## 7. Roll back (if something's wrong)

The retrain doesn't touch any code that wasn't already in `ml-engine/`. To roll back the model itself, you'd need to have backed up the old pkls before step 3.

```bash
# Before retraining, snapshot the old models:
cp random_forest.pkl     random_forest.v1.pkl
cp ngram_model.pkl       ngram_model.v1.pkl
cp ngram_vectorizer.pkl  ngram_vectorizer.v1.pkl
```

(Recommended to do this *before* step 2.)

To restore:
```bash
cp random_forest.v1.pkl     random_forest.pkl
cp ngram_model.v1.pkl       ngram_model.pkl
cp ngram_vectorizer.v1.pkl  ngram_vectorizer.pkl
docker compose restart ml-engine
```

## What to expect numerically

Rough ballpark from comparable WP-domain retrains:

| Metric | v1 (current) | v2 target |
|---|---|---|
| Train-split accuracy | 96.26% | 95-97% (no big change — that's a vanity metric) |
| **Holdout FP rate** (real WP plugins) | ~5-15% (not measured before) | **< 1%** ← the real win |
| Holdout recall on real webshells | unknown | > 95% |
| Top feature importance | `eval_count` / `dangerous_chains` | `has_plugin_header` / `wp_hook_density` should rank in top-10 — proves the trust signals are doing work |

If your holdout FP rate after retrain is > 2%, that's a signal to either:
- Tune `class_weight` in `train_model.py` (currently `{0: 1, 1: 3}`; try `{0: 1, 1: 2}` to lean more conservative)
- Add more plugin slugs to `WP_PLUGIN_SLUGS` (whichever ones produce the FPs)
- Increase synthetic infection variety (more patterns in `INJECTION_PATTERNS`)

## For the PFE defense story

Open `metrics.json` after training. The narrative is:

1. **v1 was trained on a generic corpus** (webshells + 4 WP plugins). 96% train accuracy was real, but holdout performance against real-world WordPress was poor (~X% FP rate).
2. **We identified the domain gap.** Built v2 with 30 popular plugins, varied synthetic injection, and 10 new WP-domain trust signals (plugin headers, hook density, wp_* API usage).
3. **Held-out evaluation** against plugins the model has never seen shows production FP rate dropped from ~X% to ~Y%.
4. **Feature importance** confirms the trust signals are doing work — `has_plugin_header` and `wp_hook_density` are now in the top-10 most-predictive features.

This is a credible engineering iteration story for the jury.
