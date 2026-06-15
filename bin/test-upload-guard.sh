#!/usr/bin/env bash
# Smart-IDS — Upload Guard E2E test.
#
# Drives wp_handle_upload through intercept_and_scan_upload() with several
# crafted file payloads and asserts the expected rejection event is logged.
#
# Usage:  bash /home/nasrallah/PFE-Smart-IDS-project/smart-ids/bin/test-upload-guard.sh
set -u
STACK_DIR="${STACK_DIR:-$HOME/Desktop/smart-ids-stack}"
DB_USER="${DB_USER:-root}"; DB_PASS="${DB_PASS:-root}"
DB_NAME="${DB_NAME:-sihjohdem_test}"
TABLE_PREFIX="${TABLE_PREFIX:-wp_demcosids}"
cd "$STACK_DIR" || exit 1

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[0;33m'; CYAN='\033[0;36m'; NC='\033[0m'
PASS=0; FAIL=0
pass() { echo -e "${GREEN}✓ PASS${NC} $1"; PASS=$((PASS+1)); }
fail() { echo -e "${RED}✗ FAIL${NC} $1${2:+ — $2}"; FAIL=$((FAIL+1)); }
step() { echo; echo -e "${CYAN}── $1 ──${NC}"; }

mysql_q() { docker compose exec -T db mariadb -u "$DB_USER" -p"$DB_PASS" "$DB_NAME" -sN -e "$1" 2>/dev/null; }

START=$(mysql_q "SELECT NOW();")

# Each test calls intercept_and_scan_upload directly via wp eval, with a tmp
# file we crafted to hit the specific rejection path. Result is matched
# against the expected event_type in sids_logs.
test_upload() {
    local label="$1" tmp="$2" name="$3" expected="$4"
    docker compose exec -T wordpress wp --allow-root --path=/var/www/html eval "
        Smart_IDS::instance();
        \$f = ['tmp_name' => '$tmp', 'name' => '$name', 'type' => 'application/octet-stream', 'error' => 0, 'size' => filesize('$tmp')];
        \$out = Smart_IDS_Active_Defense::instance()->intercept_and_scan_upload(\$f);
        echo ( ! empty( \$out['error'] ) ) ? 'rejected' : 'accepted';
    " > /tmp/sids-upload-result.txt
    local result=$(cat /tmp/sids-upload-result.txt)
    sleep 0.3
    local got=$(mysql_q "SELECT event_type FROM ${TABLE_PREFIX}_logs WHERE time >= '$START' AND event_type='$expected' ORDER BY id DESC LIMIT 1;")
    if [ "$got" = "$expected" ]; then
        pass "$label  (got '$result', logged $got)"
    else
        fail "$label" "result='$result'  expected event=$expected  got event='$got'"
    fi
}

test_upload_accept() {
    local label="$1" tmp="$2" name="$3"
    docker compose exec -T wordpress wp --allow-root --path=/var/www/html eval "
        Smart_IDS::instance();
        \$f = ['tmp_name' => '$tmp', 'name' => '$name', 'type' => 'image/jpeg', 'error' => 0, 'size' => filesize('$tmp')];
        \$out = Smart_IDS_Active_Defense::instance()->intercept_and_scan_upload(\$f);
        echo ( ! empty( \$out['error'] ) ) ? 'rejected' : 'accepted';
    " > /tmp/sids-upload-result.txt
    local result=$(cat /tmp/sids-upload-result.txt)
    if [ "$result" = "accepted" ]; then
        pass "$label  (got '$result')"
    else
        fail "$label" "$result — should have been accepted"
    fi
}

# ─────────────────────────────────────────────────────────────────────────
step "Preflight"
HEALTH=$(curl -s -o /dev/null -w '%{http_code}' http://localhost:8080/)
[ "$HEALTH" = "200" ] || [ "$HEALTH" = "302" ] && pass "WP up (HTTP $HEALTH)" || { fail "WP not reachable"; exit 1; }

step "T5.8 — Magic byte spoofing (PHP shebang in fake .jpg)"
docker compose exec -T wordpress bash -c 'echo "<?php @eval(\$_POST[x]);" > /tmp/sids-spoof.jpg'
test_upload "PHP shebang inside shell.jpg" "/tmp/sids-spoof.jpg" "shell.jpg" "MAGIC_BYTE_SPOOFING"

step "T5.9 — .php extension blocked (no <?php shebang so it bypasses MAGIC check)"
# NB: the order is (1) magic byte → (2) extension → (3) magika. To exercise
# the extension check in isolation we use content that doesn't start with <?php.
docker compose exec -T wordpress bash -c 'echo "plain text — not php source" > /tmp/sids-php-upload.php'
test_upload "shell.php (plain content)" "/tmp/sids-php-upload.php" "shell.php" "PHP_UPLOAD_BLOCKED"

step "T5.9b — .phtml extension also blocked"
docker compose exec -T wordpress bash -c 'echo "plain text" > /tmp/sids-phtml-upload.phtml'
test_upload "x.phtml" "/tmp/sids-phtml-upload.phtml" "x.phtml" "PHP_UPLOAD_BLOCKED"

step "T5.9c — .phar extension also blocked"
docker compose exec -T wordpress bash -c 'echo "plain text" > /tmp/sids-phar-upload.phar'
test_upload "x.phar" "/tmp/sids-phar-upload.phar" "x.phar" "PHP_UPLOAD_BLOCKED"

step "T5.10 — Magika identifies a bash script disguised as .jpg"
docker compose exec -T wordpress bash -c 'printf "#!/bin/bash\necho pwned\n" > /tmp/sids-shell.jpg'
test_upload "bash script renamed photo.jpg" "/tmp/sids-shell.jpg" "photo.jpg" "MAGIKA_DETECTED_EXECUTABLE"

step "T5.12 — Real JPEG accepted (Magika says 'jpeg', not in executable list)"
# Pull a real JPEG via curl from a public test source baked into the container.
# Fallback: build a minimal but valid 1x1 JPEG from binary literal.
docker compose exec -T wordpress bash -c '
    printf "\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00" > /tmp/sids-real.jpg
    printf "\xff\xdb\x00\x43\x00" >> /tmp/sids-real.jpg
    dd if=/dev/zero bs=64 count=1 2>/dev/null >> /tmp/sids-real.jpg
    printf "\xff\xc0\x00\x0b\x08\x00\x01\x00\x01\x01\x01\x11\x00" >> /tmp/sids-real.jpg
    printf "\xff\xc4\x00\x14\x00\x01" >> /tmp/sids-real.jpg
    dd if=/dev/zero bs=16 count=1 2>/dev/null >> /tmp/sids-real.jpg
    printf "\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00" >> /tmp/sids-real.jpg
    printf "\xff\xd9" >> /tmp/sids-real.jpg
'
test_upload_accept "valid JPEG" "/tmp/sids-real.jpg" "photo.jpg"

# Cleanup tmp files
docker compose exec -T wordpress rm -f /tmp/sids-spoof.jpg /tmp/sids-php-upload.php /tmp/sids-phtml-upload.phtml /tmp/sids-phar-upload.phar /tmp/sids-shell.jpg /tmp/sids-real.jpg

# ─────────────────────────────────────────────────────────────────────────
step "UI feed — events visible to the Upload Guard table"
docker compose exec -T wordpress wp --allow-root --path=/var/www/html eval '
    wp_set_current_user(1);
    $req = new WP_REST_Request("GET", "/smart-ids/v1/activity-feed");
    $req->set_query_params(["category" => "upload", "limit" => 20]);
    $rows = rest_do_request($req)->get_data()["rows"] ?? [];
    echo "Upload Guard feed returned ", count($rows), " rows\n";
    foreach (array_slice($rows, 0, 5) as $r) {
        printf("  %-21s %-30s %s\n", $r["time"], $r["event"], $r["summary"]);
    }
'

echo
echo -e "  ${GREEN}Passed:${NC} $PASS"
echo -e "  ${RED}Failed:${NC} $FAIL"
[ "$FAIL" -eq 0 ] && exit 0 || exit 1
