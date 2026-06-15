#!/usr/bin/env bash
# Smart-IDS — WAF Test Runner (T4.11 — T4.17 + edge cases)
#
# Usage:   bash /home/nasrallah/PFE-Smart-IDS-project/smart-ids/bin/test-waf.sh
#
# Drives raw HTTP requests at the live stack, asserts that the WAF returns
# the documented HTTP code AND wrote the expected attack_type row. Includes
# negative tests so we catch over-blocking regressions.
set -u

STACK_DIR="${STACK_DIR:-$HOME/Desktop/smart-ids-stack}"
DB_USER="${DB_USER:-root}"
DB_PASS="${DB_PASS:-root}"
DB_NAME="${DB_NAME:-sihjohdem_test}"
TABLE_PREFIX="${TABLE_PREFIX:-wp_demcosids}"
BASE_URL="${BASE_URL:-http://localhost:8080}"

cd "$STACK_DIR" || { echo "Cannot cd to $STACK_DIR"; exit 1; }

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[0;33m'; CYAN='\033[0;36m'; NC='\033[0m'
PASS=0; FAIL=0; SKIP=0
RESULTS=()

pass() { echo -e "${GREEN}PASS${NC}  $1"; PASS=$((PASS+1)); RESULTS+=("PASS $1"); }
fail() { echo -e "${RED}FAIL${NC}  $1"; [ -n "${2:-}" ] && echo "      └─ $2"; FAIL=$((FAIL+1)); RESULTS+=("FAIL $1"); }
skip() { echo -e "${YELLOW}SKIP${NC}  $1${2:+: $2}"; SKIP=$((SKIP+1)); }
hdr()  { echo; echo -e "${CYAN}── $1 ──${NC}"; }

mysql_q() { docker compose exec -T db mariadb -u "$DB_USER" -p"$DB_PASS" "$DB_NAME" -sN -e "$1" 2>/dev/null; }

# Preflight: stack reachable + WAF class loaded?
hdr "Preflight"
HEALTH=$(curl -s -o /dev/null -w '%{http_code}' "$BASE_URL/" 2>/dev/null)
if [ "$HEALTH" != "200" ] && [ "$HEALTH" != "302" ]; then
    fail "WP not reachable at $BASE_URL (HTTP $HEALTH)"; exit 1
fi
echo "  WP reachable: HTTP $HEALTH"

# Confirm WAF init hooks at priority 5
PRIO=$(docker compose exec -T wordpress grep -E "add_action.*'init'.*check_request" /var/www/html/wp-content/plugins/smart-ids/includes/class-smart-ids-firewall.php | grep -oE "[0-9]+" | tail -1)
if [ "$PRIO" = "5" ]; then
    echo "  Init priority 5 ✓ (T4.17)"
else
    fail "Init priority is '$PRIO', expected 5"
fi

START=$(mysql_q "SELECT NOW();")
echo "  Baseline: $START"

# ============================================================
# Block test — sends URL, asserts HTTP 403 + attack_log row
# ============================================================
test_block() {
    local label="$1" url="$2" expected_type="$3"
    local code=$(curl -s -o /dev/null -w '%{http_code}' "$url")
    sleep 0.4
    local got=$(mysql_q "SELECT attack_type FROM ${TABLE_PREFIX}_attack_log WHERE time >= '$START' AND attack_type='$expected_type' ORDER BY id DESC LIMIT 1;")
    if [ "$code" = "403" ] && [ "$got" = "$expected_type" ]; then
        pass "$label  (HTTP $code, logged $got)"
    else
        fail "$label" "got HTTP $code, attack_type='$got' (expected 403 + $expected_type)"
    fi
}

# ============================================================
# Pass test — asserts the WAF did NOT block this request.
# Criterion: no new row in sids_attack_log since the test baseline.
# (HTTP code is unreliable: a downstream WP/theme bug can return 500
#  on a request that the WAF correctly let through.)
# ============================================================
_count_blocks_since() {
    mysql_q "SELECT COUNT(*) FROM ${TABLE_PREFIX}_attack_log WHERE time >= '$START' AND attack_type LIKE 'WAF_%';"
}

test_pass() {
    local label="$1" url="$2"
    local before=$(_count_blocks_since)
    local code=$(curl -s -o /dev/null -w '%{http_code}' "$url")
    sleep 0.4
    local after=$(_count_blocks_since)
    if [ "$before" = "$after" ]; then
        pass "$label  (HTTP $code, WAF did not block)"
    else
        fail "$label" "WAF blocked an expected-clean request (HTTP $code, attack_log +$((after-before)))"
    fi
}

test_pass_post() {
    local label="$1" url="$2" body="$3"
    local before=$(_count_blocks_since)
    local code=$(curl -s -o /dev/null -w '%{http_code}' -d "$body" "$url")
    sleep 0.4
    local after=$(_count_blocks_since)
    if [ "$before" = "$after" ]; then
        pass "$label  (HTTP $code, WAF did not block)"
    else
        fail "$label" "WAF blocked an expected-clean POST (HTTP $code, attack_log +$((after-before)))"
    fi
}

# ============================================================
# Documented tests T4.11 — T4.16
# ============================================================
hdr "T4.11 — SQLi (UNION SELECT)"
test_block "UNION SELECT from wp_users" \
    "$BASE_URL/?id=1%20UNION%20SELECT%20password%20FROM%20wp_users" \
    "WAF_SQL_INJECTION"

hdr "T4.12 — XSS <script>"
test_block "Inline script tag" \
    "$BASE_URL/?s=<script>alert(1)</script>" \
    "WAF_XSS"

hdr "T4.13 — Path traversal (single-encoded)"
test_block "../../etc/passwd" \
    "$BASE_URL/?file=../../etc/passwd" \
    "WAF_PATH_TRAVERSAL"

hdr "T4.14 — Path traversal (double-encoded)"
test_block "..%252fetc%252fpasswd" \
    "$BASE_URL/?file=..%252fetc%252fpasswd" \
    "WAF_PATH_TRAVERSAL"

hdr "T4.15 — Stream wrapper (php://filter)"
test_block "php://filter base64 read" \
    "$BASE_URL/?inc=php://filter/read=convert.base64-encode/resource=index.php" \
    "WAF_STREAM_WRAPPERS"

hdr "T4.16 — SAFE_KEYS regression (password with #)"
test_pass_post "wp-login pwd with # not blocked" \
    "$BASE_URL/wp-login.php" \
    "log=admin&pwd=Demco%23Defense2026&wp-submit=Log+In&testcookie=1"

# ============================================================
# Extra SQLi variants
# ============================================================
hdr "Extra — SQL OR injection"
test_block "' OR 1=1" \
    "$BASE_URL/?id=1%27%20OR%201%3D1" \
    "WAF_SQL_INJECTION"

hdr "Extra — SQL time-based (SLEEP)"
test_block "sleep(5)" \
    "$BASE_URL/?id=1%20AND%20SLEEP%285%29" \
    "WAF_SQL_INJECTION"

hdr "Extra — SQL information_schema"
test_block "information_schema.tables" \
    "$BASE_URL/?id=1%20UNION%20SELECT%20*%20FROM%20information_schema.tables" \
    "WAF_SQL_INJECTION"

# ============================================================
# Extra XSS variants
# ============================================================
hdr "Extra — XSS img onerror"
test_block "<img onerror>" \
    "$BASE_URL/?s=%3Cimg%20src%3Dx%20onerror%3Dalert%281%29%3E" \
    "WAF_XSS"

hdr "Extra — XSS javascript: URL"
test_block "javascript: URL" \
    "$BASE_URL/?u=javascript%3Aalert%281%29" \
    "WAF_XSS"

hdr "Extra — XSS svg onload"
test_block "<svg onload>" \
    "$BASE_URL/?s=%3Csvg%20onload%3Dalert%281%29%3E" \
    "WAF_XSS"

# ============================================================
# Negative tests — legitimate traffic must NOT be blocked
# ============================================================
hdr "Negative — root URL"
test_pass "GET /" "$BASE_URL/"

hdr "Negative — admin page (logged-out redirect ok)"
test_pass "GET /wp-admin" "$BASE_URL/wp-admin/"

hdr "Negative — search with apostrophe"
test_pass "?s=John%27s" "$BASE_URL/?s=John%27s"

hdr "Negative — comment with quotes"
test_pass "?msg=He%20said%20hi" "$BASE_URL/?msg=He%20said%20%22hi%22"

hdr "Negative — JSON query value"
test_pass "?cfg=%7B%22a%22%3A1%7D" "$BASE_URL/?cfg=%7B%22a%22%3A1%7D"

hdr "Negative — file naming with dots"
test_pass "?n=v1.2.3-final" "$BASE_URL/?n=v1.2.3-final"

hdr "Negative — POST password field with ; "
test_pass_post "wp-login pwd with ;" \
    "$BASE_URL/wp-login.php" \
    "log=admin&pwd=p%3Bword&wp-submit=Log+In&testcookie=1"

# ============================================================
# Logs surface — does the FIM/WAF event reach sids_logs too?
# ============================================================
hdr "Audit — WAF_BLOCK rows in sids_logs"
LOGS=$(mysql_q "SELECT COUNT(*) FROM ${TABLE_PREFIX}_logs WHERE event_type='WAF_BLOCK' AND time >= '$START';")
if [ "$LOGS" -gt 0 ]; then
    pass "WAF_BLOCK events recorded in sids_logs (count=$LOGS)"
else
    fail "WAF_BLOCK" "0 rows in sids_logs — Threats tab won't show these"
fi

# ============================================================
# Summary
# ============================================================
echo
echo -e "${CYAN}══════════════════════════════════════════════════${NC}"
echo -e "${CYAN}  WAF Test Summary${NC}"
echo -e "${CYAN}══════════════════════════════════════════════════${NC}"
echo -e "  ${GREEN}Passed:${NC}  $PASS"
echo -e "  ${RED}Failed:${NC}  $FAIL"
echo -e "  ${YELLOW}Skipped:${NC} $SKIP"
echo
if [ "$FAIL" -gt 0 ]; then
    echo -e "${RED}Failures:${NC}"
    printf '%s\n' "${RESULTS[@]}" | grep '^FAIL' | sed 's/^FAIL/  /'
    exit 1
fi
exit 0
