<?php
/**
 * Smart-IDS Notifications
 *
 * Email alerts for quarantine, block, and LLM events.
 *
 * @package Smart_IDS
 * @since 1.0.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Smart_IDS_Notifications {

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	const TOKEN_TTL_HOURS = 24;

	/**
	 * Catalog of all events the admin can opt in/out of receiving emails for.
	 * Grouped by domain for the Settings UI. `default` controls the initial
	 * state on a fresh install / before the admin has saved their choices.
	 *
	 * Adding a new event: add the key here AND wrap the corresponding
	 * wp_mail() call site with `if ( $notif->should_send( '<key>', $path ) ) { … }`.
	 */
	const NOTIFY_EVENTS = array(
		'critical' => array(
			'label'       => 'Critical — recommended ON',
			'description' => 'High-severity events that almost always warrant immediate attention.',
			'events'      => array(
				'ml_quarantine'    => array( 'label' => 'File quarantined by ML (mean ≥ 0.60)', 'default' => true ),
				'ml_block'         => array( 'label' => 'File blocked by ML (chain / strong-agree / close-confidence)', 'default' => true ),
				'llm_block'        => array( 'label' => 'File deleted after LLM confirmed malicious', 'default' => true ),
				'llm_quarantine'   => array( 'label' => 'File held in quarantine after LLM verdict (suspicious / uncertain)', 'default' => true ),
				'protected_alert'  => array( 'label' => 'Protected file (wp-config, wp-load, plugin core, etc.) flagged', 'default' => true ),
				'c2_observed'      => array( 'label' => 'C2 callback observed inside a webshell (Layer 0)',                'default' => true ),
				'honeytoken'       => array( 'label' => 'Honey token triggered (attacker found the trap)',                 'default' => true ),
				'brute_lockout'    => array( 'label' => 'Brute-force IP lockout (threshold reached)',                      'default' => true ),
				'immutability'     => array( 'label' => 'Immutability lock detected — auto-remediation FAILED (manual intervention required)', 'default' => true ),
				'immutability_remediated' => array( 'label' => 'Immutability lock detected — auto-remediation SUCCEEDED (file unlocked again)', 'default' => false ),
				'upload_blocked'   => array( 'label' => 'Malicious upload blocked (magic byte spoof / Magika / MIME)',    'default' => true ),
				'c2_blocked'       => array( 'label' => 'Layer 2 outbound firewall blocked a request',                     'default' => true ),
			),
		),
		'informational' => array(
			'label'       => 'Informational — file changes & probes',
			'description' => 'Useful for audit visibility. Throttled to 1 email per file per hour so a single noisy file can\'t flood your inbox.',
			'events'      => array(
				'fim_drift_php'      => array( 'label' => 'PHP file modified (FIM detected, ML cleared as benign)',     'default' => false ),
				'fim_drift_noncode'  => array( 'label' => 'Non-PHP file modified (config, JS, CSS, .htaccess, …)',     'default' => true  ),
				'fim_core_mismatch'  => array( 'label' => 'WP core file modified (no prior version matched — investigate)', 'default' => true  ),
				'fim_outdated'       => array( 'label' => 'WP core file outdated (matches an older WP release — safe)', 'default' => false ),
				'fim_new_php'        => array( 'label' => 'New PHP file added to the baseline',                         'default' => false ),
				'protected_drift'    => array( 'label' => 'Protected file (wp-config, etc.) drifted on disk',           'default' => true  ),
				'waf_block'          => array( 'label' => 'WAF blocked a request (SQLi / XSS / path traversal / …)',    'default' => false ),
				'brute_failure'      => array( 'label' => 'Failed login attempt (before lockout)',                       'default' => false ),
				'llm_benign'         => array( 'label' => 'LLM released a flagged file as benign',                       'default' => false ),
				'layer0_hold'        => array( 'label' => 'Layer 0 HOLD path triggered (score ≥ 50)',                    'default' => false ),
				'ml_timeout'         => array( 'label' => 'ML engine timed out during analysis',                         'default' => false ),
			),
		),
		'admin' => array(
			'label'       => 'Admin actions — audit trail',
			'description' => 'Notifications about actions you (or another admin) performed in the UI. Mostly useful for multi-admin sites.',
			'events'      => array(
				'ip_manual_block'    => array( 'label' => 'An IP was manually blocked from the admin UI',                'default' => false ),
				'ip_manual_unblock'  => array( 'label' => 'An IP was released from the jail via the admin UI',           'default' => false ),
				'c2_host_blocked'    => array( 'label' => 'A C2 host was added to the iptables block list',              'default' => false ),
				'c2_host_unblocked'  => array( 'label' => 'A C2 host was removed from the iptables block list',          'default' => false ),
				'fim_accept'         => array( 'label' => 'A drifted file was accepted as the new baseline',             'default' => false ),
				'targeted_scan'      => array( 'label' => 'A Targeted File Scan (FIM + ML + LLM) completed',             'default' => false ),
				'fim_manual_inspect' => array( 'label' => 'A file was inspected from FIM Baseline',                      'default' => false ),
				'ml_reanalyze'       => array( 'label' => 'An ML re-run was triggered from XAI Forensics',               'default' => false ),
				'layer0_redeploy'    => array( 'label' => 'Layer 0 interceptor was redeployed',                          'default' => false ),
			),
		),
	);

	/** Default-on event keys, derived from NOTIFY_EVENTS for new installs. */
	public static function default_event_config(): array {
		$out = array();
		foreach ( self::NOTIFY_EVENTS as $group ) {
			foreach ( $group['events'] as $key => $meta ) {
				$out[ $key ] = (bool) $meta['default'];
			}
		}
		return $out;
	}

	public function init(): void {}

	/**
	 * Whether the admin has opted in to email notifications for this event.
	 *
	 * @param string $event_key  e.g. 'fim_drift_php' (from NOTIFY_EVENTS).
	 * @return bool
	 */
	public function should_notify( string $event_key ): bool {
		$config = get_option( 'smart_ids_notify_events', null );
		if ( ! is_array( $config ) ) {
			// First boot: fall back to per-event defaults from the catalog.
			$config = self::default_event_config();
		}
		if ( isset( $config[ $event_key ] ) ) {
			return (bool) $config[ $event_key ];
		}
		// Unknown key — fall back to catalog default if present, else off.
		foreach ( self::NOTIFY_EVENTS as $group ) {
			if ( isset( $group['events'][ $event_key ] ) ) {
				return (bool) $group['events'][ $event_key ]['default'];
			}
		}
		return false;
	}

	/**
	 * should_notify + a per-(event, dedupe-key) throttle. Returns true at most
	 * once per hour for the same combo, so a file that drifts 50 times in one
	 * scan emits ONE email, not 50. Pass the file path (or attacker IP, host,
	 * etc.) as the dedupe key.
	 */
	public function should_send( string $event_key, string $dedupe = '' ): bool {
		if ( ! $this->should_notify( $event_key ) ) {
			return false;
		}
		$transient_key = 'sids_notify_throttle_' . md5( $event_key . '|' . $dedupe );
		if ( get_transient( $transient_key ) ) {
			return false;
		}
		set_transient( $transient_key, 1, HOUR_IN_SECONDS );
		return true;
	}

	/**
	 * Resolve the recipient for Smart-IDS alerts. Falls back to the WP admin email
	 * when the plugin-specific override is empty or invalid.
	 */
	private function recipient(): string {
		$override = trim( (string) get_option( 'smart_ids_notify_email', '' ) );
		if ( '' !== $override && is_email( $override ) ) {
			return $override;
		}
		return (string) get_option( 'admin_email' );
	}

	/**
	 * Issue a single-use, time-bounded HMAC review token for one-click email actions.
	 *
	 * @return string The token (also stored row-wise in sids_notifications).
	 */
	public function issue_review_token( int $bl_id, string $action, string $type = 'review', string $message = '' ): string {
		if ( ! in_array( $action, array( 'allow', 'block' ), true ) ) {
			return '';
		}
		$secret = wp_salt( 'auth' );
		$nonce  = bin2hex( random_bytes( 16 ) );
		$token  = hash_hmac( 'sha256', $bl_id . '|' . $action . '|' . $nonce, $secret );

		global $wpdb;
		$wpdb->insert( $wpdb->prefix . 'sids_notifications', array(
			'type'       => $type,
			'message'    => $message,
			'bl_id'      => $bl_id,
			'action'     => $action,
			'token'      => $token,
			'expires_at' => gmdate( 'Y-m-d H:i:s', time() + self::TOKEN_TTL_HOURS * HOUR_IN_SECONDS ),
		), array( '%s', '%s', '%d', '%s', '%s', '%s' ) ); // phpcs:ignore
		return $token;
	}

	/**
	 * Atomically consume (mark used) a review token if it is still valid.
	 * Returns the matched row id, or 0 on failure.
	 */
	public function consume_review_token( int $bl_id, string $action, string $token ): int {
		global $wpdb;
		$table = $wpdb->prefix . 'sids_notifications';
		$now   = current_time( 'mysql', true );
		$updated = $wpdb->query( $wpdb->prepare(
			"UPDATE {$table} SET used_at = %s, is_read = 1
			  WHERE bl_id = %d AND action = %s AND token = %s
			    AND used_at IS NULL AND expires_at > %s",
			$now, $bl_id, $action, $token, $now
		) ); // phpcs:ignore
		if ( ! $updated ) {
			return 0;
		}
		return (int) $wpdb->get_var( $wpdb->prepare(
			"SELECT id FROM {$table} WHERE bl_id = %d AND action = %s AND token = %s",
			$bl_id, $action, $token
		) ); // phpcs:ignore
	}

	public function send_quarantine_alert( string $file_path, float $rf, float $ng, int $bl_id ): void {
		if ( ! $this->should_send( 'ml_quarantine', $file_path ) ) {
			return;
		}
		$admin_email = $this->recipient();
		$subject     = __( '[Smart-IDS] File Quarantined', 'smart-ids' );
		$forensics   = add_query_arg( array( 'page' => 'smart-ids-forensics', 'id' => $bl_id ), admin_url( 'admin.php' ) );
		$allow_token = $this->issue_review_token( $bl_id, 'allow', 'quarantine', sprintf( 'File %s quarantined (RF=%.4f, NG=%.4f)', $file_path, $rf, $ng ) );
		$block_token = $this->issue_review_token( $bl_id, 'block', 'quarantine', '' );
		$allow_url   = $this->review_url( $bl_id, 'allow', $allow_token );
		$block_url   = $this->review_url( $bl_id, 'block', $block_token );
		$message     = sprintf(
			__( "A file has been quarantined by Smart-IDS.\n\nFile: %s\nRF Score: %.4f\nNG Score: %.4f\n\nReview: %s\nAllow (one-click): %s\nBlock (one-click): %s\n\nOne-click links expire in %d hours.", 'smart-ids' ),
			$file_path,
			$rf,
			$ng,
			$forensics,
			$allow_url,
			$block_url,
			self::TOKEN_TTL_HOURS
		);
		wp_mail( $admin_email, $subject, $message );
	}

	private function review_url( int $bl_id, string $action, string $token ): string {
		return add_query_arg(
			array( 'page' => 'smart-ids-review', 'id' => $bl_id, 'action' => $action, 'token' => $token ),
			admin_url( 'admin.php' )
		);
	}

	public function send_block_alert( string $file_path, float $rf, float $ng, int $bl_id = 0 ): void {
		if ( ! $this->should_send( 'ml_block', $file_path ) ) {
			return;
		}
		$admin_email = $this->recipient();
		$subject     = __( '[Smart-IDS] File Blocked', 'smart-ids' );
		// False-positive escape hatch: a blocked file keeps its .smartids-quarantine
		// shadow, so a one-click 'allow' restores it from the inbox. Same single-use
		// HMAC token + nonce-confirmed review page as the quarantine emails.
		$restore = '';
		if ( $bl_id > 0 ) {
			$restore_token = $this->issue_review_token( $bl_id, 'allow', 'block', sprintf( 'Restore blocked file %s (RF=%.4f, NG=%.4f)', $file_path, $rf, $ng ) );
			if ( '' !== $restore_token ) {
				$restore = sprintf(
					__( "\nWas this a false positive? Restore the file (one-click, expires in %d h):\n%s\n", 'smart-ids' ),
					self::TOKEN_TTL_HOURS,
					$this->review_url( $bl_id, 'allow', $restore_token )
				);
			}
		}
		$message = sprintf(
			__( "A file has been blocked and deleted by Smart-IDS.\n\nFile: %s\nRF Score: %.4f\nNG Score: %.4f\n%s\nIf this was expected, no further action is required.", 'smart-ids' ),
			$file_path,
			$rf,
			$ng,
			$restore
		);
		wp_mail( $admin_email, $subject, $message );
	}

	public function send_block_alert_with_reason( string $file_path, float $rf, float $ng, string $llm_reason, int $bl_id = 0 ): void {
		if ( ! $this->should_send( 'llm_block', $file_path ) ) {
			return;
		}
		$admin_email = $this->recipient();
		$subject     = __( '[Smart-IDS] File Blocked (LLM Confirmed Malicious)', 'smart-ids' );
		$restore = '';
		if ( $bl_id > 0 ) {
			$restore_token = $this->issue_review_token( $bl_id, 'allow', 'block', sprintf( 'Restore LLM-blocked file %s', $file_path ) );
			if ( '' !== $restore_token ) {
				$restore = sprintf(
					__( "\nDisagree with this verdict? Restore the file (one-click, expires in %d h):\n%s\n", 'smart-ids' ),
					self::TOKEN_TTL_HOURS,
					$this->review_url( $bl_id, 'allow', $restore_token )
				);
			}
		}
		$message = sprintf(
			__( "Smart-IDS quarantined a file in the ML gray zone and the LLM independently confirmed it as malicious. The file has been deleted.\n\nFile: %s\nRF Score: %.4f\nNG Score: %.4f\n\nLLM Reasoning: %s\n%s\nIf this was expected, no further action is required.", 'smart-ids' ),
			$file_path,
			$rf,
			$ng,
			$llm_reason,
			$restore
		);
		wp_mail( $admin_email, $subject, $message );
	}

	public function send_quarantine_alert_with_reason( string $file_path, float $rf, float $ng, int $bl_id, string $llm_verdict, string $llm_reason ): void {
		// 'protected' as the special verdict signals it came from the protected-paths
		// alert branch in Decision::apply; everything else is an LLM-driven quarantine.
		$event_key = ( 'protected' === $llm_verdict ) ? 'protected_alert'
			: ( 'benign' === $llm_verdict ? 'llm_benign' : 'llm_quarantine' );
		if ( ! $this->should_send( $event_key, $file_path ) ) {
			return;
		}
		$admin_email = $this->recipient();
		$subject     = sprintf( __( '[Smart-IDS] File Quarantined (LLM: %s)', 'smart-ids' ), $llm_verdict );
		$forensics   = add_query_arg( array( 'page' => 'smart-ids-forensics', 'id' => $bl_id ), admin_url( 'admin.php' ) );

		// One-click actions — only for a genuine quarantine HOLD (the file is in
		// the shadow awaiting a decision). NOT offered for 'benign' (already
		// restored) or 'protected' (core/bootstrap files are never auto-removed
		// by design, so a one-click "block" would be misleading). Same HMAC
		// single-use, 24h-expiry token mechanism as send_quarantine_alert().
		$actions = '';
		if ( ! in_array( $llm_verdict, array( 'protected', 'benign' ), true ) ) {
			$allow_token = $this->issue_review_token( $bl_id, 'allow', 'quarantine', sprintf( 'LLM quarantine %s (RF=%.4f, NG=%.4f)', $file_path, $rf, $ng ) );
			$block_token = $this->issue_review_token( $bl_id, 'block', 'quarantine', '' );
			$actions     = sprintf(
				__( "\n— Act from your inbox (one-click, links expire in %d h) —\nRelease / mark safe:    %s\nConfirm block / delete: %s\n", 'smart-ids' ),
				self::TOKEN_TTL_HOURS,
				$this->review_url( $bl_id, 'allow', $allow_token ),
				$this->review_url( $bl_id, 'block', $block_token )
			);
		}

		$message = sprintf(
			__( "Smart-IDS quarantined a file. LLM verdict: %s.\n\nFile: %s\nRF Score: %.4f\nNG Score: %.4f\n\nLLM Reasoning: %s\n\nView forensics: %s\n%s\nAction required: review in the Smart-IDS dashboard.", 'smart-ids' ),
			$llm_verdict,
			$file_path,
			$rf,
			$ng,
			$llm_reason,
			$forensics,
			$actions
		);
		wp_mail( $admin_email, $subject, $message );
	}

	public function email_admin( string $subject, string $message ): void {
		$admin_email = $this->recipient();
		wp_mail( $admin_email, '[Smart-IDS] ' . $subject, $message );
	}

	/**
	 * Opt-in + throttled one-shot notification for the simpler event types
	 * that don't need structured one-click review tokens. Wraps should_send()
	 * (admin opt-in checkbox AND a 1-hour per-(event, dedupe) throttle) and
	 * email_admin(), so each call site stays a single line.
	 *
	 * @param string $event_key  A key from NOTIFY_EVENTS.
	 * @param string $dedupe     Throttle key (file path, IP, host, …). A stable
	 *                           value collapses a storm to one email per hour.
	 * @return bool True if an email was actually dispatched.
	 */
	public function notify_event( string $event_key, string $dedupe, string $subject, string $message ): bool {
		if ( ! $this->should_send( $event_key, $dedupe ) ) {
			return false;
		}
		$this->email_admin( $subject, $message );
		return true;
	}
}
