<?php
/**
 * Smart-IDS Firewall
 *
 * @package Smart_IDS
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Smart_IDS_Firewall {

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	public function init(): void {
		add_action( 'init', array( $this, 'check_request' ), 5 );
	}

	public function check_request(): void {
		$ip = Smart_IDS_Utils::get_client_ip();
		global $wpdb;
		
		// Check for global IP blocks
		$table = $wpdb->prefix . 'sids_ip_blocks';
		if ( $wpdb->get_var( "SHOW TABLES LIKE '{$table}'" ) === $table ) {
			$blocked = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE ip_address = %s AND lockout_time > NOW()", $ip ) ); // phpcs:ignore
			if ( $blocked ) {
				wp_die( esc_html__( 'Access denied by Smart-IDS Firewall.', 'smart-ids' ), 'Blocked', array( 'response' => 403 ) );
			}
		}

		// Perform WAF payload inspection
		$this->inspect_payload( $_GET, 'GET' );
		$this->inspect_payload( $_POST, 'POST' );
		$this->inspect_payload( $_COOKIE, 'COOKIE' );
	}

	/**
	 * Field names whose values must never be inspected by the WAF.
	 * They are user secrets (passwords, secret keys, OTP codes) that
	 * legitimately contain any characters including SQL meta-chars.
	 * Inspecting them produces false positives AND leaks the value
	 * into sids_logs / sids_attack_log.
	 */
	const SAFE_KEYS = array(
		'pwd', 'pass', 'pass1', 'pass2', 'password',
		'user_pass', 'user_password',
		'current_password', 'new_password', 'confirm_password',
		'otp', 'totp', '2fa_code',
		'wp_customize',  // serialized customizer payload, not user input
	);

	private function is_safe_key( string $key ): bool {
		$lc = strtolower( $key );
		if ( in_array( $lc, self::SAFE_KEYS, true ) ) {
			return true;
		}
		// Heuristic: any key ending in these suffixes is a secret.
		foreach ( array( '_pass', '_password', '_secret', '_token' ) as $suffix ) {
			if ( strlen( $lc ) > strlen( $suffix ) && substr( $lc, -strlen( $suffix ) ) === $suffix ) {
				return true;
			}
		}
		return false;
	}

	private function inspect_payload( array $payload, string $method ): void {
		foreach ( $payload as $key => $value ) {
			if ( is_array( $value ) ) {
				$this->inspect_payload( $value, $method );
				continue;
			}
			if ( $this->is_safe_key( (string) $key ) ) {
				continue;
			}
			$this->check_patterns( (string) $value, $key, $method );
		}
	}

	private function check_patterns( string $value, string $key, string $method ): void {
		if ( empty( $value ) ) {
			return;
		}

		// Decode obfuscation (single and double URL encoding)
		$decoded = rawurldecode( $value );
		$double_decoded = rawurldecode( $decoded );
		$normalized = strtolower( $double_decoded );

		$patterns = array(
			'SQL_INJECTION' => array(
				'/(?:union\s+select|select\s+.*\s+from|insert\s+into\s+.*\s+values|update\s+.*\s+set|delete\s+from)/i',
				'/(?:drop\s+table|alter\s+table|create\s+table|truncate\s+table)/i',
				'/(?:\'|%27)\s*(?:or|and)\s*(?:\'|%27|\d|=|<|>)/i',
				'/(?:--|#|\/\*).*$/i',
				'/concat\s*\(/i',
				'/group_concat\s*\(/i',
				'/information_schema/i',
				'/sleep\s*\(\s*\d+\s*\)/i',
				'/benchmark\s*\(/i',
				'/waitfor\s+delay/i',
				'/into\s+outfile/i',
				'/load_file\s*\(/i',
				'/xp_cmdshell\s*\(?/i',
				'/(?:\bor\b|\band\b)\s+(\d+|\'[^\']*\'|"[^"]*")\s*=\s*\1/i',
				'/;\s*(?:drop|delete|update|insert|exec|shutdown)\b/i',
				'/extractvalue\s*\(/i',
				'/updatexml\s*\(/i',
				'/(?:cast|convert)\s*\(\s*0x[0-9a-f]+/i',
			),
			'XSS' => array(
				'/<script[^>]*>.*<\/script>/is',
				'/javascript\s*:/i',
				'/vbscript\s*:/i',
				'/on(?:load|error|click|mouseover|submit|keydown|keyup|focus|blur|toggle|animationstart)\s*=/i',
				'/document\.(?:cookie|location|write)/i',
				'/window\.location/i',
				'/eval\s*\(/i',
				'/alert\s*\(/i',
				'/<iframe[^>]*\bsrc\s*=/i',
				'/<svg[^>]*\bon(?:load|error|animationstart)\s*=/i',
			),
			'PATH_TRAVERSAL' => array(
				'/\.\.(?:\/|\\\\|%2f|%5c|%252f|%255c)/i',
				'/(?:\/etc\/passwd|\/etc\/shadow|\/windows\/win\.ini)/i',
			),
			'STREAM_WRAPPERS' => array(
				'/php:\/\/(?:filter|input|output|memory|temp)/i',
				'/(?:data|expect|zip|phar|glob|file):\/\//i',
			),
			'LFI' => array(
				'/(?:include|require)(?:_once)?\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE)|php:\/\/)/i',
			),
		);

		foreach ( $patterns as $category => $regexes ) {
			foreach ( $regexes as $regex ) {
				if ( preg_match( $regex, $normalized ) ) {
					$this->trigger_waf_block( $category, $value, $key, $method );
				}
			}
		}
	}

	private function trigger_waf_block( string $category, string $payload, string $key, string $method ): void {
		global $wpdb;
		$ip       = Smart_IDS_Utils::get_client_ip();
		$logged   = $this->is_safe_key( $key ) ? '<redacted>' : substr( $payload, 0, 200 );
		$details  = wp_json_encode( array(
			'category' => $category,
			'payload'  => $logged,
			'key'      => $key,
			'method'   => $method,
			'uri'      => $_SERVER['REQUEST_URI'] ?? '',
		) );

		$wpdb->insert( $wpdb->prefix . 'sids_logs', array(
			'time'       => current_time( 'mysql' ),
			'event_type' => 'WAF_BLOCK',
			'severity'   => 8,
			'details'    => $details,
			'ip_address' => $ip,
		) ); // phpcs:ignore

		$wpdb->insert( $wpdb->prefix . 'sids_attack_log', array(
			'time'        => current_time( 'mysql' ),
			'attack_type' => 'WAF_' . $category,
			'ip_address'  => $ip,
			'details'     => $details,
		) ); // phpcs:ignore

		// Opt-in email BEFORE wp_die() (which exits). Throttled per IP so a
		// scanner spraying payloads produces one heads-up, not hundreds.
		$notif = Smart_IDS::instance()->get_notifications();
		if ( $notif ) {
			$notif->notify_event(
				'waf_block',
				$ip,
				sprintf( __( 'WAF blocked a request (%s)', 'smart-ids' ), $category ),
				sprintf( __( "The Smart-IDS WAF blocked a request.\n\nCategory: %s\nIP: %s\nField: %s (%s)\nURI: %s\n\nThe request was rejected with HTTP 403.", 'smart-ids' ), $category, $ip, $key, $method, $_SERVER['REQUEST_URI'] ?? '' )
			);
		}

		wp_die( esc_html__( 'Request blocked by Smart-IDS WAF.', 'smart-ids' ), 'Blocked', array( 'response' => 403 ) );
	}
}
