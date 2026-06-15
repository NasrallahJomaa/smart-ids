<?php
/**
 * Smart-IDS HoneyToken
 *
 * @package Smart_IDS
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Smart_IDS_HoneyToken {

	public static function get_uuid_name(): string {
		$uuid = get_option( 'smart_ids_honeytoken_uuid' );
		if ( ! $uuid ) {
			$uuid = wp_generate_uuid4();
			update_option( 'smart_ids_honeytoken_uuid', $uuid );
		}
		return $uuid . '-backup.sql.php';
	}

	public static function deploy_trap_file(): void {
		$name = self::get_uuid_name();
		$path = ABSPATH . $name;
		if ( ! file_exists( $path ) ) {
			$content = "<?php\n// Smart-IDS HoneyToken\n";
			$content .= "require_once dirname(__FILE__) . '/wp-load.php';\n";
			$content .= "Smart_IDS_HoneyToken::trigger_trap();\n";
			file_put_contents( $path, $content );
		}
	}

	public static function remove_trap(): void {
		$name = self::get_uuid_name();
		$path = ABSPATH . $name;
		if ( file_exists( $path ) ) {
			@unlink( $path );
		}
	}

	public static function trigger_trap(): void {
		$ip = Smart_IDS_Utils::get_client_ip();
		if ( Smart_IDS_Utils::is_private_ip( $ip ) ) {
			wp_die( 'Honeytoken triggered from private IP. Ignoring.', 'Smart-IDS', array( 'response' => 403 ) );
		}
		
		global $wpdb;
		$table = $wpdb->prefix . 'sids_ip_blocks';
		
		// 10-year permanent ban
		$lockout = gmdate( 'Y-m-d H:i:s', time() + ( 10 * 365 * 24 * 3600 ) );
		
		$wpdb->replace( $table, array(
			'ip_address'      => $ip,
			'failed_attempts' => 99,
			'reason'          => 'Honeytoken trigger',
			'lockout_time'    => $lockout,
		), array( '%s', '%d', '%s', '%s' ) );

		$wpdb->insert( $wpdb->prefix . 'sids_logs', array(
			'time'       => current_time( 'mysql' ),
			'event_type' => 'HONEYTOKEN_TRIGGERED',
			'severity'   => 10,
			'details'    => wp_json_encode( array( 'uri' => $_SERVER['REQUEST_URI'] ?? '' ) ),
			'ip_address' => $ip,
		) ); // phpcs:ignore

		$wpdb->insert( $wpdb->prefix . 'sids_attack_log', array(
			'time'        => current_time( 'mysql' ),
			'attack_type' => 'HONEYTOKEN_TRIGGERED',
			'ip_address'  => $ip,
			'details'     => wp_json_encode( array( 'uri' => $_SERVER['REQUEST_URI'] ?? '', 'user_agent' => substr( (string) ( $_SERVER['HTTP_USER_AGENT'] ?? '' ), 0, 200 ) ) ),
		) ); // phpcs:ignore

		$notif = Smart_IDS::instance()->get_notifications();
		if ( $notif && $notif->should_send( 'honeytoken', $ip ) ) {
			$notif->email_admin( __( 'Smart-IDS Alert: Honeytoken Triggered', 'smart-ids' ), sprintf( __( 'IP %s has been permanently banned for triggering the honeytoken.', 'smart-ids' ), $ip ) );
		}

		// Denial-deception response: pretend the trap file doesn't exist. A
		// 403 would tell the attacker "I'm here, and I'm blocking you" —
		// confirming there's a real defense to evade. A 404 is the same
		// response a missing file would give, so an automated scanner can't
		// tell trap from no-such-file. Mirrors Layer 0's _sids_send_404()
		// pattern for consistent stealth behaviour across the plugin.
		if ( ! headers_sent() ) {
			http_response_code( 404 );
			header( 'Content-Type: text/html; charset=UTF-8' );
			header( 'X-Content-Type-Options: nosniff' );
		}
		echo "<!DOCTYPE html>\n<html>\n<head><title>404 Not Found</title></head>\n<body>\n<h1>Not Found</h1>\n<p>The requested URL was not found on this server.</p>\n</body>\n</html>\n";
		exit;
	}
}
