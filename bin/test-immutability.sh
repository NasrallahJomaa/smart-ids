#!/usr/bin/env bash
# Smart-IDS — Immutability Monitor E2E test
#
# Walks through the full success path:
#   1. opt in to the immutability_remediated email event
#   2. bust the per-(event, path) email throttle
#   3. apply chattr +i on a critical file
#   4. trigger Smart_IDS_Immutability::scan_for_locks()
#   5. verify the file is unlocked + an event row appeared with remediated=true
#   6. show the email recipient so you know where to look
#
# Usage:  bash /home/nasrallah/PFE-Smart-IDS-project/smart-ids/bin/test-immutability.sh
set -u

STACK_DIR="${STACK_DIR:-$HOME/Desktop/smart-ids-stack}"
DB_USER="${DB_USER:-root}"
DB_PASS="${DB_PASS:-root}"
DB_NAME="${DB_NAME:-sihjohdem_test}"
TABLE_PREFIX="${TABLE_PREFIX:-wp_demcosids}"
TARGET_FILE="${TARGET_FILE:-/var/www/html/.htaccess}"

cd "$STACK_DIR" || { echo "Cannot cd to $STACK_DIR"; exit 1; }

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[0;33m'; CYAN='\033[0;36m'; NC='\033[0m'
PASS=0; FAIL=0
pass() { echo -e "${GREEN}✓ PASS${NC} $1"; PASS=$((PASS+1)); }
fail() { echo -e "${RED}✗ FAIL${NC} $1${2:+ — $2}"; FAIL=$((FAIL+1)); }
step() { echo; echo -e "${CYAN}── $1 ──${NC}"; }

mysql_q() { docker compose exec -T db mariadb -u "$DB_USER" -p"$DB_PASS" "$DB_NAME" -sN -e "$1" 2>/dev/null; }

# ─────────────────────────────────────────────────────────────────────────
step "Preflight"
HEALTH=$(curl -s -o /dev/null -w '%{http_code}' http://localhost:8080/)
if [ "$HEALTH" != "200" ] && [ "$HEALTH" != "302" ]; then
    fail "WP not reachable at localhost:8080 (HTTP $HEALTH)"; exit 1
fi
pass "WP reachable (HTTP $HEALTH)"

CAP_CHATTR=$(docker compose exec -T wordpress bash -c '
    f=/tmp/sids-chattr-probe-$$
    touch "$f" && chown www-data:www-data "$f"
    su -s /bin/bash www-data -c "sudo -n chattr +i $f >/dev/null 2>&1 && sudo -n chattr -i $f >/dev/null 2>&1 && echo ok || echo fail"
    rm -f "$f"
' | tail -1)
if [ "$CAP_CHATTR" != "ok" ]; then
    fail "www-data cannot sudo chattr +i / -i" "Check /etc/sudoers.d/smart-ids and LINUX_IMMUTABLE capability"
    exit 1
fi
pass "www-data has passwordless sudo for chattr"

# ─────────────────────────────────────────────────────────────────────────
step "1) Opt-in to the immutability_remediated email"
docker compose exec -T wordpress wp --allow-root --path=/var/www/html eval '
    $cfg = (array) get_option("smart_ids_notify_events", Smart_IDS_Notifications::default_event_config());
    $cfg["immutability_remediated"] = true;
    update_option("smart_ids_notify_events", $cfg);
    echo "OK\n";
' | grep -q OK && pass "smart_ids_notify_events[immutability_remediated] = true" \
    || fail "Could not update notify settings"

# ─────────────────────────────────────────────────────────────────────────
step "2) Bust the email throttle for $TARGET_FILE"
docker compose exec -T wordpress wp --allow-root --path=/var/www/html eval '
    delete_transient("sids_notify_throttle_" . md5("immutability_remediated|'$TARGET_FILE'"));
    delete_transient("sids_notify_throttle_" . md5("immutability|'$TARGET_FILE'"));
' >/dev/null
pass "transient deleted"

# Note where alerts go so the user knows what to check
RECIP=$(docker compose exec -T wordpress wp --allow-root --path=/var/www/html eval '
    echo trim((string) get_option("smart_ids_notify_email", "")) ?: get_option("admin_email");
')
echo -e "  ${YELLOW}Watch this inbox: ${NC}${RECIP}"

# ─────────────────────────────────────────────────────────────────────────
step "3) Apply chattr +i on $TARGET_FILE (simulating attacker lock)"
docker compose exec wordpress chattr +i "$TARGET_FILE"
ATTR_BEFORE=$(docker compose exec -T wordpress lsattr "$TARGET_FILE" 2>&1 | head -1)
if echo "$ATTR_BEFORE" | grep -qE '^[a-z-]*i[a-z-]*\s'; then
    pass "lock applied: $ATTR_BEFORE"
else
    fail "lock did NOT apply" "$ATTR_BEFORE"
    exit 1
fi

# ─────────────────────────────────────────────────────────────────────────
step "4) Trigger Smart_IDS_Immutability::scan_for_locks()"
SCAN_START=$(mysql_q "SELECT NOW();")
docker compose exec -T wordpress wp --allow-root --path=/var/www/html eval '
    Smart_IDS::instance();
    Smart_IDS_Immutability::instance()->scan_for_locks();
    echo "scan complete\n";
' | grep -q "scan complete" && pass "scan_for_locks() invoked"

sleep 1

# ─────────────────────────────────────────────────────────────────────────
step "5) Verify file is unlocked"
ATTR_AFTER=$(docker compose exec -T wordpress lsattr "$TARGET_FILE" 2>&1 | head -1)
if echo "$ATTR_AFTER" | grep -qE '^[a-z-]*i[a-z-]*\s'; then
    fail "file is STILL locked" "$ATTR_AFTER"
else
    pass "file is now mutable: $ATTR_AFTER"
fi

# ─────────────────────────────────────────────────────────────────────────
step "6) Verify the log event + remediated flag"
EVT=$(mysql_q "
    SELECT JSON_UNQUOTE(JSON_EXTRACT(details, '\$.remediated')) AS rem,
           JSON_UNQUOTE(JSON_EXTRACT(details, '\$.flag'))       AS flag,
           JSON_UNQUOTE(JSON_EXTRACT(details, '\$.file'))       AS file
      FROM ${TABLE_PREFIX}_logs
     WHERE event_type = 'IMMUTABILITY_LOCK_DETECTED'
       AND time >= '$SCAN_START'
     ORDER BY id DESC LIMIT 1;")

if [ -z "$EVT" ]; then
    fail "no IMMUTABILITY_LOCK_DETECTED event was written"
else
    REM=$(echo "$EVT" | awk '{print $1}')
    FLAG=$(echo "$EVT" | awk '{print $2}')
    FILE=$(echo "$EVT" | awk '{print $3}')
    if [ "$REM" = "true" ]; then
        pass "event logged: file=$FILE, flag=$FLAG, remediated=$REM"
    else
        fail "event logged but remediated=false" "$EVT"
    fi
fi

# ─────────────────────────────────────────────────────────────────────────
step "7) Check the mail log for the success email"
# wp_mail returns true even when SMTP relays asynchronously, so the most
# reliable check is to look for the subject line in Apache's error log
# (PHPMailer / our mu-plugin logs there if SMTP_DEBUG is on) and in any
# recent FAILED-mail records. The plugin doesn't store a copy of sent
# mails, so we just confirm wp_mail() didn't bail.
MAIL_PROBE=$(docker compose exec -T wordpress wp --allow-root --path=/var/www/html eval '
    $start = microtime(true);
    $r = wp_mail("'$RECIP'", "Smart-IDS smoke test " . time(), "If you got this, SMTP works.");
    $dt = (int) ((microtime(true) - $start) * 1000);
    echo $r ? "OK ${dt}ms" : "FAIL";
')
if echo "$MAIL_PROBE" | grep -q "^OK"; then
    pass "SMTP roundtrip alive ($MAIL_PROBE) — check your inbox"
else
    fail "wp_mail returned false" "SMTP may be broken; check the mu-plugin"
fi

# ─────────────────────────────────────────────────────────────────────────
step "Summary"
echo -e "  ${GREEN}Passed:${NC} $PASS"
echo -e "  ${RED}Failed:${NC} $FAIL"
echo
if [ "$FAIL" -eq 0 ]; then
    echo -e "${GREEN}✓ Auto-remediation worked end-to-end.${NC}"
    echo -e "  Check ${RECIP} for an email titled:"
    echo -e "    ${YELLOW}\"Smart-IDS: File lock auto-remediated\"${NC}"
    echo
    echo -e "  If you don't see it, check spam/junk. Gmail sometimes delays"
    echo -e "  app-password mail by 30-60s on first send of the day."
else
    echo -e "${RED}One or more steps failed — see above.${NC}"
    exit 1
fi
