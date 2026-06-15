<?php
/**
 * Smart-IDS Deception Module
 *
 * @package Smart_IDS
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Smart_IDS_Deception {

	private static $instance = null;
	const C2_INTEL_OPTION = 'smart_ids_c2_intel';
	const MAX_INTEL_ENTRIES = 500;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}
	private function __clone() {}
	public function __wakeup() {}

	public function init(): void {
		add_action( 'smart_ids_c2_callback_detected', array( $this, 'handle_c2_callback' ), 10, 4 );
	}

	public function handle_c2_callback( string $attacker_ip, string $c2_url, string $file_path, array $extra = array() ): array {
		$this->record_intel( $attacker_ip, $c2_url, $file_path, $extra );
		$block = $this->block_c2( $c2_url );
		if ( $block['blocked'] ) {
			$this->log_event( 'DECEPTION_ACTIVE', 9, array( 'attacker_ip' => $attacker_ip, 'c2_url' => $c2_url, 'method' => $block['method'] ) );
			return array( 'action' => 'release', 'blocked' => true, 'method' => $block['method'] );
		}
		return array( 'action' => 'release', 'blocked' => false, 'method' => 'none' );
	}

	private function block_c2( string $c2_url ): array {
		$host = parse_url( $c2_url, PHP_URL_HOST );
		if ( ! $host ) {
			return array( 'blocked' => false, 'method' => 'none' );
		}
		if ( 'Linux' === PHP_OS_FAMILY && get_option( 'smart_ids_iptables_enabled', false ) ) {
			$ip = gethostbyname( $host );
			if ( $ip && $ip !== $host && filter_var( $ip, FILTER_VALIDATE_IP ) ) {
				$esc = escapeshellarg( $ip );
				$check = (string) @shell_exec( "iptables -C OUTPUT -d {$esc} -j DROP 2>/dev/null; echo $?" );
				if ( '0' !== trim( $check ) ) {
					@shell_exec( "iptables -I OUTPUT -d {$esc} -j DROP 2>/dev/null" );
				}
				$verify = (string) @shell_exec( "iptables -C OUTPUT -d {$esc} -j DROP 2>/dev/null; echo $?" );
				if ( '0' === trim( $verify ) ) {
					return array( 'blocked' => true, 'method' => 'iptables' );
				}
			}
		}
		return array( 'blocked' => false, 'method' => 'none' );
	}

	private function record_intel( string $attacker_ip, string $c2_url, string $file_path, array $extra ): void {
		$intel = (array) get_option( self::C2_INTEL_OPTION, array() );
		$intel[] = array( 'ts' => current_time( 'mysql', true ), 'attacker_ip' => $attacker_ip, 'c2_url' => $c2_url, 'file_path' => $file_path, 'extra' => $extra );
		if ( count( $intel ) > self::MAX_INTEL_ENTRIES ) {
			$intel = array_slice( $intel, -self::MAX_INTEL_ENTRIES );
		}
		update_option( self::C2_INTEL_OPTION, $intel, false );
	}

	private function log_event( string $type, int $severity, array $details ): void {
		global $wpdb;
		$wpdb->insert( $wpdb->prefix . 'sids_logs', array( 'time' => current_time( 'mysql' ), 'event_type' => $type, 'severity' => $severity, 'details' => wp_json_encode( $details ), 'ip_address' => $details['attacker_ip'] ?? '' ) ); // phpcs:ignore
	}
}
