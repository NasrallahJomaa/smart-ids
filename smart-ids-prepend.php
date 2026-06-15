<?php
/**
 * Smart-IDS Layer 0 Prepend Interceptor
 *
 * Zero WordPress dependencies. Runs before every PHP request.
 * Uses flat-file architecture for extreme speed and resilience.
 *
 * @package Smart_IDS
 */

$_sids_config_file = dirname( __FILE__ ) . '/smart-ids-config.php';
$_sids_cfg = file_exists( $_sids_config_file ) ? (array) include $_sids_config_file : array();

if ( ! defined( 'SIDS_HOLD_THRESHOLD' ) ) {
	define( 'SIDS_HOLD_THRESHOLD', isset( $_sids_cfg['threshold']['hold'] ) ? (int) $_sids_cfg['threshold']['hold'] : 50 );
}
if ( ! defined( 'SIDS_ASYNC_SCAN_URL' ) ) {
	define( 'SIDS_ASYNC_SCAN_URL', isset( $_sids_cfg['async_scan_url'] ) ? (string) $_sids_cfg['async_scan_url'] : '' );
}
if ( ! defined( 'SIDS_LOG_URL' ) ) {
	define( 'SIDS_LOG_URL', isset( $_sids_cfg['log_url'] ) ? (string) $_sids_cfg['log_url'] : '' );
}
if ( ! defined( 'SIDS_DECEPTION_URL' ) ) {
	define( 'SIDS_DECEPTION_URL', isset( $_sids_cfg['deception_url'] ) ? (string) $_sids_cfg['deception_url'] : '' );
}
if ( ! defined( 'SIDS_HOLD_RESULT_URL' ) ) {
	define( 'SIDS_HOLD_RESULT_URL', isset( $_sids_cfg['hold_result_url'] ) ? (string) $_sids_cfg['hold_result_url'] : '' );
}
if ( ! defined( 'SIDS_ML_API_URL' ) ) {
	define( 'SIDS_ML_API_URL', isset( $_sids_cfg['ml_url'] ) ? (string) $_sids_cfg['ml_url'] : 'http://smart-ids-ml-engine:5000/analyze' );
}
if ( ! defined( 'SIDS_ML_API_KEY' ) ) {
	define( 'SIDS_ML_API_KEY', isset( $_sids_cfg['ml_key'] ) ? (string) $_sids_cfg['ml_key'] : '' );
}
if ( ! defined( 'SIDS_ASYNC_HTTP_TIMEOUT' ) ) {
	define( 'SIDS_ASYNC_HTTP_TIMEOUT', 3 );
}
if ( ! defined( 'SIDS_ML_SYNC_TIMEOUT' ) ) {
	define( 'SIDS_ML_SYNC_TIMEOUT', 5 );
}
if ( ! defined( 'SIDS_ABSPATH' ) && isset( $_sids_cfg['abspath'] ) ) {
	define( 'SIDS_ABSPATH', (string) $_sids_cfg['abspath'] );
}

$_sids_script = isset( $_SERVER['SCRIPT_FILENAME'] ) ? (string) $_SERVER['SCRIPT_FILENAME'] : '';

if ( '' === $_sids_script || ! str_ends_with( strtolower( $_sids_script ), '.php' ) ) {
	return;
}

if ( PHP_SAPI === 'cli' ) {
	return;
}

// Full PHP-request traffic ledger (admin opt-in via the "Live PHP Traffic"
// panel). We register a single shutdown handler here so EVERY PHP request is
// recorded exactly once — even the ones that `return` early below (wp-admin,
// score < 30) or `exit` via _sids_send_404(): PHP runs shutdown functions on
// both return and exit. The score is filled in later via $GLOBALS once it's
// computed (-1 = "scan skipped", e.g. wp-admin; -2 = "blocklist 404").
//
// Deliberately a flat-file append (no DB, no outbound HTTP) so the pre-boot
// hot path stays cheap, and self-rotating so it can never fill the disk.
$GLOBALS['_sids_traffic_score'] = -1;
register_shutdown_function(
	function () {
		$uri = isset( $_SERVER['REQUEST_URI'] ) ? (string) $_SERVER['REQUEST_URI'] : '';
		// Don't log the admin dashboard's own REST polling (activity-feed,
		// c2-surveillance, traffic, etc.). Those are the monitor watching
		// itself and would drown out real site + attacker traffic. They're all
		// under the plugin's own /wp-json/smart-ids/v1/ namespace.
		if ( false !== strpos( $uri, 'smart-ids/v1/' ) ) {
			return;
		}
		$log = dirname( __FILE__ ) . '/traffic.log';
		$max = 5 * 1024 * 1024; // 5 MB cap → start fresh past this.
		$row = json_encode( array(
			't' => gmdate( 'Y-m-d H:i:s' ),
			'ip' => _sids_client_ip(),
			'm'  => isset( $_SERVER['REQUEST_METHOD'] ) ? (string) $_SERVER['REQUEST_METHOD'] : '',
			'u'  => $uri,
			'f'  => isset( $_SERVER['SCRIPT_FILENAME'] ) ? (string) $_SERVER['SCRIPT_FILENAME'] : '',
			's'  => (int) ( $GLOBALS['_sids_traffic_score'] ?? -1 ),
		) );
		if ( false === $row ) {
			return;
		}
		if ( @filesize( $log ) > $max ) {
			@file_put_contents( $log, '', LOCK_EX );
		}
		@file_put_contents( $log, $row . "\n", FILE_APPEND | LOCK_EX );
	}
);

// Cron-recovery bypass: wp-cron.php MUST be reachable even when blocklist.json
// is in a bad state, because WP-Cron is what fires the per-minute safety_resync
// that REWRITES blocklist.json. If a polluted blocklist 404s wp-cron.php, the
// resync can never run and the site is stuck 404'ing forever. This bypass
// runs BEFORE the blocklist check so cron-recovery cannot be locked out.
if ( false !== strpos( $_sids_script, '/wp-cron.php' ) ) {
	return;
}

// 1. Instant Blocklist Check (Flat File)
$_sids_blocklist_file = dirname( __FILE__ ) . '/blocklist.json';
if ( file_exists( $_sids_blocklist_file ) ) {
	$_sids_blocklist = json_decode( file_get_contents( $_sids_blocklist_file ), true );
	if ( isset( $_sids_blocklist[ $_sids_script ] ) ) {
		error_log( 'Smart-IDS: Blocked request to malicious file ' . $_sids_script );
		$GLOBALS['_sids_traffic_score'] = -2; // marker: known-bad, blocklist 404
		_sids_send_404();
	}
}

$_sids_skip = array( '/wp-admin/', '/wp-includes/' );
foreach ( $_sids_skip as $skip ) {
	if ( false !== strpos( $_sids_script, $skip ) ) {
		return;
	}
}

// 2. Score Request
$_sids_score = _sids_score_request( $_sids_script );
$GLOBALS['_sids_traffic_score'] = $_sids_score;

if ( $_sids_score < 30 ) {
	if ( $_sids_score > 0 ) {
		error_log( 'Smart-IDS: Score ' . $_sids_score . ' for ' . $_sids_script . ' (Passed)' );
	}
	return;
}

$_sids_content = file_exists( $_sids_script ) ? (string) @file_get_contents( $_sids_script ) : '';

if ( '' === $_sids_content ) {
	return;
}

$_sids_ip          = _sids_client_ip();
$_sids_request_uri = isset( $_SERVER['REQUEST_URI'] ) ? (string) $_SERVER['REQUEST_URI'] : '';
$_sids_file_hash   = hash( 'sha256', $_sids_content );

// 3. Verdict Cache Check (Flat File)
$_sids_cache_file = dirname( __FILE__ ) . '/verdict_cache.json';
if ( file_exists( $_sids_cache_file ) ) {
	$_sids_cache = json_decode( file_get_contents( $_sids_cache_file ), true );
	if ( isset( $_sids_cache[ $_sids_file_hash ] ) ) {
		$cached = $_sids_cache[ $_sids_file_hash ];
		if ( 'malicious' === $cached['verdict'] || 'suspicious' === $cached['verdict'] ) {
			_sids_send_404();
		}
		return; // Benign, let it run
	}
}

// 4. Async Scan or Hold
if ( $_sids_score < SIDS_HOLD_THRESHOLD ) {
	register_shutdown_function( function () use ( $_sids_script, $_sids_content, $_sids_file_hash, $_sids_score, $_sids_ip, $_sids_request_uri ) {
		if ( function_exists( 'fastcgi_finish_request' ) ) {
			@fastcgi_finish_request();
		}
		@ignore_user_abort( true );
		_sids_post_async_scan( $_sids_script, $_sids_content, $_sids_file_hash, $_sids_score, $_sids_ip, $_sids_request_uri );
	} );
	return;
}

// 5. Synchronous HOLD & ML Call
$_sids_ml = _sids_call_ml_sync( $_sids_script, $_sids_content );

if ( null === $_sids_ml ) {
	error_log( 'Smart-IDS: LAYER0_ML_TIMEOUT_RELEASED for ' . $_sids_script );
	_sids_post_log_async( 'LAYER0_ML_TIMEOUT_RELEASED', 6, array( 'file_path' => $_sids_script, 'score' => $_sids_score, 'ip' => $_sids_ip, 'uri' => $_sids_request_uri ) );
	return;
}

_sids_handle_hold_decision( $_sids_ml, $_sids_script, $_sids_content, $_sids_file_hash, $_sids_score, $_sids_ip, $_sids_request_uri );
return;


function _sids_score_request( string $script_file ): int {
	$score = 0;

	if ( false !== strpos( $script_file, '/uploads/' ) ) {
		$score += 70;
	}

	if ( defined( 'SIDS_ABSPATH' ) ) {
		$score += _sids_noncore_root_score( $script_file );
	}

	if ( ! _sids_is_in_baseline( $script_file ) ) {
		$score += 50;
	}

	if ( isset( $_GET ) && is_array( $_GET ) ) {
		$base64_seen   = false;
		$md5_seen      = false;
		$cryptic_count = 0;
		foreach ( $_GET as $key => $value ) {
			if ( ! is_string( $value ) ) {
				continue;
			}
			if ( ! $base64_seen && _sids_looks_base64( $value ) ) {
				$score       += 30;
				$base64_seen = true;
			}
			if ( ! $md5_seen && preg_match( '/^[a-f0-9]{32}$/i', $value ) ) {
				$score    += 20;
				$md5_seen = true;
			}
			if ( strlen( (string) $key ) <= 2 ) {
				$cryptic_count++;
			}
		}
		$score += min( $cryptic_count * 10, 30 );
	}

	return min( $score, 100 );
}

function _sids_looks_base64( string $value ): bool {
	$len = strlen( $value );
	if ( $len < 8 || 0 !== $len % 4 ) {
		return false;
	}
	if ( ! preg_match( '/^[A-Za-z0-9+\/]+={0,2}$/', $value ) ) {
		return false;
	}
	// Require mixed case to filter out hex hashes and plain identifiers.
	return (bool) ( preg_match( '/[A-Z]/', $value ) && preg_match( '/[a-z]/', $value ) );
}

function _sids_noncore_root_score( string $script_file ): int {
	$core = array( 'index.php', 'wp-config.php', 'xmlrpc.php' );
	$base = basename( $script_file );
	if ( in_array( $base, $core, true ) ) {
		return 0;
	}
	if ( defined( 'SIDS_ABSPATH' ) && 0 === strpos( $script_file, SIDS_ABSPATH ) ) {
		$rel = substr( $script_file, strlen( SIDS_ABSPATH ) );
		if ( false === strpos( $rel, '/' ) ) {
			return 20;
		}
	}
	return 0;
}

function _sids_is_in_baseline( string $script_file ): bool {
	$paths_file = dirname( __FILE__ ) . '/fim_paths.json';
	if ( file_exists( $paths_file ) ) {
		$paths = json_decode( file_get_contents( $paths_file ), true );
		if ( is_array( $paths ) ) {
			return isset( $paths[ $script_file ] );
		}
	}
	return true; // Fail-safe
}

function _sids_client_ip(): string {
	$keys = array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'REMOTE_ADDR' );
	foreach ( $keys as $key ) {
		if ( ! empty( $_SERVER[ $key ] ) ) {
			$ips = explode( ',', (string) $_SERVER[ $key ] );
			$ip  = trim( $ips[0] );
			if ( filter_var( $ip, FILTER_VALIDATE_IP ) ) {
				return $ip;
			}
		}
	}
	return '0.0.0.0';
}

function _sids_call_ml_sync( string $file_path, string $content ): ?array {
	if ( ! function_exists( 'curl_init' ) ) {
		return null;
	}
	$payload = json_encode( array( 'file_content' => base64_encode( $content ), 'file_path' => $file_path ) );
	$ch = curl_init( SIDS_ML_API_URL );
	curl_setopt_array( $ch, array(
		CURLOPT_POST           => true,
		CURLOPT_POSTFIELDS     => $payload,
		CURLOPT_RETURNTRANSFER => true,
		CURLOPT_TIMEOUT        => SIDS_ML_SYNC_TIMEOUT,
		CURLOPT_CONNECTTIMEOUT => 2,
		CURLOPT_HTTPHEADER     => array( 'Content-Type: application/json', 'X-Smart-IDS-Key: ' . SIDS_ML_API_KEY ),
		CURLOPT_SSL_VERIFYPEER => false,
		CURLOPT_NOSIGNAL       => 1,
	) );
	$response = curl_exec( $ch );
	$http_code = curl_getinfo( $ch, CURLINFO_HTTP_CODE );
	curl_close( $ch );
	if ( false === $response || 200 !== $http_code ) {
		return null;
	}
	$data = json_decode( $response, true );
	return is_array( $data ) ? $data : null;
}

function _sids_handle_hold_decision( array $ml, string $file_path, string $content, string $file_hash, int $score, string $ip, string $uri ): void {
	$classification = $ml['classification'] ?? array();
	$checks         = $classification['checks'] ?? array();
	$ml_details     = $classification['ml_details'] ?? array();
	$rf             = (float) ( $ml_details['rf_score'] ?? $ml['rf_score'] ?? 0 );
	$ng             = (float) ( $ml_details['ngram_score'] ?? $ml['ng_score'] ?? 0 );
	$chain          = (bool) ( $checks['chains'] ?? ( isset( $classification['confidence'] ) && $classification['confidence'] == 0.99 && $classification['status'] === 'malicious' ) );
	$whitelist      = (bool) ( $checks['whitelist'] ?? ( isset( $classification['confidence'] ) && $classification['confidence'] == 1.0 && $classification['status'] === 'benign' ) );
	
	if ( $whitelist ) {
		return;
	}

	// Dispatch the full ML result to the WP side for canonical persistence
	// (sids_blocklist row, sids_verdict_cache, quarantine/unlink, admin email).
	// Fire-and-forget after fastcgi_finish_request so the attacker's 404/200 isn't delayed.
	_sids_post_hold_result_async( $file_path, $file_hash, $ml, $score, $ip, $uri );

	// Mean-based decision rule (v1.1.1) — must mirror Smart_IDS_Decision::evaluate().
	$mean = ( $rf + $ng ) / 2.0;
	$gap  = abs( $rf - $ng );
	$immediate_block = $chain || ( $rf >= 0.85 && $ng >= 0.85 ) || ( $mean >= 0.85 && $gap <= 0.10 );

	if ( $chain ) {
		$route = 'chain_detector';
	} elseif ( $rf >= 0.85 && $ng >= 0.85 ) {
		$route = 'ml_strong_agree';
	} elseif ( $mean >= 0.85 && $gap <= 0.10 ) {
		$route = 'ml_close_confidence';
	} elseif ( $mean >= 0.60 ) {
		$route = 'ml_uncertain';
	} else {
		$route = 'pass';
	}
	
	if ( $immediate_block ) {
		$c2_urls = _sids_extract_c2_urls( $content );
		if ( ! empty( $c2_urls ) ) {
			// SPEC: Layer 0 OBSERVES C2 callbacks; the admin (not the prepend)
			// decides whether to block the host/IP. We resolve the IP for each
			// extracted URL and record a deception event per URL, so the admin
			// UI can group by host and offer a one-click block. No iptables /
			// hosts mutation happens here — see Active_Defense::sync_iptables_rules()
			// which reads the admin-managed smart_ids_iptables_c2_ips option.
			foreach ( $c2_urls as $c2_url ) {
				$host = _sids_extract_host( $c2_url );
				if ( '' === $host ) {
					continue;
				}
				$c2_ip = gethostbyname( $host );
				$resolved = ( $c2_ip && $c2_ip !== $host && filter_var( $c2_ip, FILTER_VALIDATE_IP ) ) ? $c2_ip : '';
				_sids_post_deception_event_async(
					$ip, $c2_url, $file_path, 'observe', false,
					array( 'rf_score' => $rf, 'ngram_score' => $ng, 'route' => $route, 'uri' => $uri, 'score' => $score, 'host' => $host, 'resolved_ip' => $resolved )
				);
			}
			_sids_post_log_async(
				'LAYER0_C2_OBSERVED', 7,
				array( 'file_path' => $file_path, 'c2_urls' => $c2_urls, 'attacker_ip' => $ip, 'uri' => $uri )
			);
			return;
		}
		_sids_post_log_async( 'LAYER0_HOLD_BLOCKED', 9, array( 'file_path' => $file_path, 'score' => $score, 'rf_score' => $rf, 'ngram_score' => $ng, 'route' => $route, 'ip' => $ip, 'uri' => $uri ) );
		_sids_send_404();
	}
	
	if ( $mean >= 0.60 ) {
		_sids_post_log_async( 'LAYER0_HOLD_QUARANTINE', 6, array( 'file_path' => $file_path, 'score' => $score, 'rf_score' => $rf, 'ngram_score' => $ng, 'route' => $route, 'ip' => $ip, 'uri' => $uri ) );
		_sids_send_404();
	}
	
	_sids_post_log_async( 'LAYER0_HOLD_PASSED', 3, array( 'file_path' => $file_path, 'score' => $score, 'rf_score' => $rf, 'ngram_score' => $ng, 'uri' => $uri ) );
}

function _sids_extract_c2_urls( string $content ): array {
	if ( ! preg_match_all( '#https?://[^\s\'"<>\)]+#i', $content, $matches ) ) {
		return array();
	}
	$safe_hosts = array( 'wordpress.org', 'api.wordpress.org', 'downloads.wordpress.org', 'github.com', 'raw.githubusercontent.com', 'google.com', 'googleapis.com', 'gstatic.com', 'jquery.com', 'cloudflare.com', 'bootstrapcdn.com', 'wp.com', 'jetpack.com', 'automattic.com', 'localhost', '127.0.0.1' );
	$urls = array();
	foreach ( $matches[0] as $url ) {
		$host = _sids_extract_host( $url );
		if ( '' === $host ) {
			continue;
		}
		$is_safe = false;
		foreach ( $safe_hosts as $safe ) {
			if ( false !== stripos( $host, $safe ) ) {
				$is_safe = true;
				break;
			}
		}
		if ( ! $is_safe ) {
			$urls[] = $url;
		}
	}
	return array_unique( $urls );
}

function _sids_extract_host( string $url ): string {
	$parts = parse_url( $url );
	return isset( $parts['host'] ) ? strtolower( $parts['host'] ) : '';
}

function _sids_block_c2_iptables( string $ip ): bool {
	if ( ! function_exists( 'shell_exec' ) ) {
		return false;
	}
	// Use `sudo -n iptables` because Apache runs as www-data, which can't
	// touch iptables directly. The Smart-IDS docker image grants passwordless
	// sudo for /sbin/iptables and /usr/sbin/iptables via /etc/sudoers.d/smart-ids.
	// -n: never prompt; if sudo is unavailable, fail fast rather than block on stdin.
	$escaped = escapeshellarg( $ip );
	$check   = (string) @shell_exec( "sudo -n iptables -C OUTPUT -d {$escaped} -j DROP 2>/dev/null; echo \$?" );
	if ( '0' === trim( $check ) ) {
		return true;
	}
	@shell_exec( "sudo -n iptables -I OUTPUT -d {$escaped} -j DROP 2>/dev/null" );
	$verify = (string) @shell_exec( "sudo -n iptables -C OUTPUT -d {$escaped} -j DROP 2>/dev/null; echo \$?" );
	return '0' === trim( $verify );
}

function _sids_block_c2_hosts( string $host ): bool {
	$hosts_file = '/etc/hosts';
	if ( ! file_exists( $hosts_file ) || ! is_writable( $hosts_file ) ) {
		return false;
	}
	$existing = (string) @file_get_contents( $hosts_file );
	if ( false !== strpos( $existing, ' ' . $host . ' ' ) || false !== strpos( $existing, ' ' . $host . "\n" ) || false !== strpos( $existing, ' ' . $host . "\r\n" ) ) {
		return true;
	}
	$entry = "\n127.0.0.1 {$host}  # Smart-IDS C2 block " . gmdate( 'Y-m-d' ) . "\n";
	return false !== @file_put_contents( $hosts_file, $existing . $entry, LOCK_EX );
}

function _sids_post_async_scan( string $file_path, string $content, string $file_hash, int $score, string $ip, string $uri ): void {
	if ( ! function_exists( 'curl_init' ) ) {
		return;
	}
	if ( '' === SIDS_ASYNC_SCAN_URL ) {
		return;
	}
	$payload = json_encode( array( 'file_path' => $file_path, 'file_content' => base64_encode( $content ), 'file_hash' => $file_hash, 'score' => $score, 'ip' => $ip, 'request_uri' => $uri ) );
	$ch = curl_init( SIDS_ASYNC_SCAN_URL );
	curl_setopt_array( $ch, array(
		CURLOPT_POST           => true,
		CURLOPT_POSTFIELDS     => $payload,
		CURLOPT_RETURNTRANSFER => true,
		CURLOPT_TIMEOUT        => SIDS_ASYNC_HTTP_TIMEOUT,
		CURLOPT_CONNECTTIMEOUT => 2,
		CURLOPT_HTTPHEADER     => array( 'Content-Type: application/json', 'X-Smart-IDS-Prepend-Key: ' . SIDS_ML_API_KEY ),
		CURLOPT_SSL_VERIFYPEER => false,
		CURLOPT_NOSIGNAL       => 1,
	) );
	@curl_exec( $ch );
	curl_close( $ch );
}

function _sids_post_hold_result_async( string $file_path, string $file_hash, array $ml_result, int $score, string $ip, string $uri ): void {
	register_shutdown_function( function () use ( $file_path, $file_hash, $ml_result, $score, $ip, $uri ) {
		if ( function_exists( 'fastcgi_finish_request' ) ) {
			@fastcgi_finish_request();
		}
		@ignore_user_abort( true );
		if ( ! function_exists( 'curl_init' ) || '' === SIDS_HOLD_RESULT_URL ) {
			return;
		}
		$payload = json_encode( array(
			'file_path'   => $file_path,
			'file_hash'   => $file_hash,
			'ml_result'   => $ml_result,
			'score'       => $score,
			'ip'          => $ip,
			'request_uri' => $uri,
		) );
		$ch = curl_init( SIDS_HOLD_RESULT_URL );
		curl_setopt_array( $ch, array(
			CURLOPT_POST           => true,
			CURLOPT_POSTFIELDS     => $payload,
			CURLOPT_RETURNTRANSFER => true,
			CURLOPT_TIMEOUT        => 5,
			CURLOPT_CONNECTTIMEOUT => 2,
			CURLOPT_HTTPHEADER     => array( 'Content-Type: application/json', 'X-Smart-IDS-Prepend-Key: ' . SIDS_ML_API_KEY ),
			CURLOPT_SSL_VERIFYPEER => false,
			CURLOPT_NOSIGNAL       => 1,
		) );
		@curl_exec( $ch );
		curl_close( $ch );
	} );
}

function _sids_post_deception_event_async( string $attacker_ip, string $c2_url, string $file_path, string $method, bool $blocked, array $extra = array() ): void {
	register_shutdown_function( function () use ( $attacker_ip, $c2_url, $file_path, $method, $blocked, $extra ) {
		if ( ! function_exists( 'curl_init' ) || '' === SIDS_DECEPTION_URL ) {
			return;
		}
		$payload = json_encode( array(
			'attacker_ip' => $attacker_ip,
			'c2_url'      => $c2_url,
			'file_path'   => $file_path,
			'method'      => $method,
			'blocked'     => $blocked,
			'extra'       => $extra,
		) );
		$ch = curl_init( SIDS_DECEPTION_URL );
		curl_setopt_array( $ch, array(
			CURLOPT_POST           => true,
			CURLOPT_POSTFIELDS     => $payload,
			CURLOPT_RETURNTRANSFER => true,
			CURLOPT_TIMEOUT        => 3,
			CURLOPT_CONNECTTIMEOUT => 2,
			CURLOPT_HTTPHEADER     => array( 'Content-Type: application/json', 'X-Smart-IDS-Prepend-Key: ' . SIDS_ML_API_KEY ),
			CURLOPT_SSL_VERIFYPEER => false,
			CURLOPT_NOSIGNAL       => 1,
		) );
		@curl_exec( $ch );
		curl_close( $ch );
	} );
}

function _sids_post_log_async( string $event_type, int $severity, array $details ): void {
	register_shutdown_function( function () use ( $event_type, $severity, $details ) {
		if ( ! function_exists( 'curl_init' ) || '' === SIDS_LOG_URL ) {
			return;
		}
		$payload = json_encode( array( 'event_type' => $event_type, 'severity' => $severity, 'details' => $details ) );
		$ch = curl_init( SIDS_LOG_URL );
		curl_setopt_array( $ch, array(
			CURLOPT_POST           => true,
			CURLOPT_POSTFIELDS     => $payload,
			CURLOPT_RETURNTRANSFER => true,
			CURLOPT_TIMEOUT        => 2,
			CURLOPT_CONNECTTIMEOUT => 1,
			CURLOPT_HTTPHEADER     => array( 'Content-Type: application/json', 'X-Smart-IDS-Prepend-Key: ' . SIDS_ML_API_KEY ),
			CURLOPT_SSL_VERIFYPEER => false,
			CURLOPT_NOSIGNAL       => 1,
		) );
		@curl_exec( $ch );
		curl_close( $ch );
	} );
}

function _sids_send_404(): void {
	if ( ! headers_sent() ) {
		http_response_code( 404 );
		header( 'Content-Type: text/html; charset=UTF-8' );
		header( 'X-Content-Type-Options: nosniff' );
	}
	echo "<!DOCTYPE html>\n<html>\n<head><title>404 Not Found</title></head>\n<body>\n<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n</body>\n</html>\n";
	exit;
}
