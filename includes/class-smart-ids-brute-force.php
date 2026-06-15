<?php
/**
 * Smart-IDS Brute Force Protection
 *
 * @package Smart_IDS
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Smart_IDS_Brute_Force {

	private static $instance = null;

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
		add_action( 'wp_login_failed', array( $this, 'log_failure' ) );
	}

	/**
	 * Defaults for the admin-tunable thresholds. Match the original
	 * hardcoded values so behavior is unchanged on a fresh install.
	 */
	const DEFAULT_THRESHOLD     = 5;
	const DEFAULT_LOCKOUT_MIN   = 60;
	const DEFAULT_ADMIN_PENALTY = 3;

	public static function get_settings(): array {
		return array(
			'threshold'     => (int) get_option( 'smart_ids_bf_threshold',     self::DEFAULT_THRESHOLD ),
			'lockout_min'   => (int) get_option( 'smart_ids_bf_lockout_min',   self::DEFAULT_LOCKOUT_MIN ),
			'admin_penalty' => (int) get_option( 'smart_ids_bf_admin_penalty', self::DEFAULT_ADMIN_PENALTY ),
			// Default ON for prod safety — admin must explicitly opt out for
			// dev/test scenarios where every request looks like it's coming
			// from a private IP (e.g. Docker behind localhost mapping).
			'skip_private'  => (bool) get_option( 'smart_ids_bf_skip_private', true ),
		);
	}

	public function log_failure( string $username ): void {
		$cfg = self::get_settings();
		$ip  = Smart_IDS_Utils::get_client_ip();

		// Opt-out toggle: admin can disable the private-IP skip in dev.
		// Without this toggle, every Docker-side test request looks like
		// 172.21.0.1 (a 172.16/12 private range) and the rate-limit
		// silently never engages — masking the protection in testing.
		if ( $cfg['skip_private'] && Smart_IDS_Utils::is_private_ip( $ip ) ) {
			return;
		}

		// Admin / privileged usernames get a heavier penalty per failure.
		$penalty = 1;
		$lc      = strtolower( $username );
		if ( 'admin' === $lc || 'administrator' === $lc ) {
			$penalty = $cfg['admin_penalty'];
		} else {
			$user = get_user_by( 'login', $username );
			if ( $user && $user->has_cap( 'manage_options' ) ) {
				$penalty = $cfg['admin_penalty'];
			}
		}

		global $wpdb;
		$table = $wpdb->prefix . 'sids_ip_blocks';

		// Bail safely if the table hasn't been created yet (early activation).
		if ( $wpdb->get_var( "SHOW TABLES LIKE '{$table}'" ) !== $table ) {
			return;
		}

		$threshold      = max( 1, $cfg['threshold'] );
		$lockout_secs   = max( 60, $cfg['lockout_min'] * 60 );
		$attempts_after = $penalty;
		$locked         = false;

		$existing = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE ip_address = %s", $ip ) ); // phpcs:ignore
		if ( $existing ) {
			$attempts_after = (int) $existing->failed_attempts + $penalty;
			$locked         = $attempts_after >= $threshold;
			$lockout        = $locked ? gmdate( 'Y-m-d H:i:s', time() + $lockout_secs ) : $existing->lockout_time;
			$wpdb->update( $table, array( 'failed_attempts' => $attempts_after, 'lockout_time' => $lockout ), array( 'id' => $existing->id ) ); // phpcs:ignore
		} else {
			$locked  = $penalty >= $threshold;
			$lockout = $locked ? gmdate( 'Y-m-d H:i:s', time() + $lockout_secs ) : null;
			$wpdb->insert( $table, array( 'ip_address' => $ip, 'failed_attempts' => $penalty, 'reason' => 'Brute force', 'lockout_time' => $lockout ) ); // phpcs:ignore
		}

		$wpdb->insert( $wpdb->prefix . 'sids_attack_log', array(
			'time'        => current_time( 'mysql' ),
			'attack_type' => $locked ? 'BRUTE_FORCE_LOCKOUT' : 'BRUTE_FORCE_FAILURE',
			'ip_address'  => $ip,
			'details'     => wp_json_encode( array(
				'username'  => substr( $username, 0, 64 ),
				'penalty'   => $penalty,
				'attempts'  => $attempts_after,
				'threshold' => $threshold,
				'locked'    => $locked,
			) ),
		) ); // phpcs:ignore

		// Opt-in email. Throttled per IP so a single attacker can't flood the
		// inbox; a lockout supersedes the per-failure notice for the same IP.
		$notif = Smart_IDS::instance()->get_notifications();
		if ( $notif ) {
			$safe_user = substr( $username, 0, 64 );
			if ( $locked ) {
				$notif->notify_event(
					'brute_lockout',
					$ip,
					__( 'Brute-force IP lockout', 'smart-ids' ),
					sprintf( __( "An IP has been locked out for repeated failed logins.\n\nIP: %s\nLast username tried: %s\nAttempts: %d (threshold %d)\nLockout: %d minutes\n\nRelease it from Layer 1 → Threats if this was you.", 'smart-ids' ), $ip, $safe_user, $attempts_after, $threshold, max( 1, $cfg['lockout_min'] ) )
				);
			} else {
				$notif->notify_event(
					'brute_failure',
					$ip,
					__( 'Failed login attempt', 'smart-ids' ),
					sprintf( __( "A failed login attempt was recorded (no lockout yet).\n\nIP: %s\nUsername tried: %s\nAttempts so far: %d of %d before lockout.", 'smart-ids' ), $ip, $safe_user, $attempts_after, $threshold )
				);
			}
		}
	}
}
