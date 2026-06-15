<?php
/**
 * Smart-IDS Decision Engine
 *
 * Centralized application of the locked ML + LLM decision rule.
 *
 * Locked rule (mean-based, v1.1.1):
 *   mean = (RF + NG) / 2
 *   gap  = |RF - NG|
 *
 *   chain                                   -> BLOCK
 *   RF >= 0.85 AND NG >= 0.85               -> BLOCK
 *   mean >= 0.85 AND gap <= 0.10            -> BLOCK
 *   mean >= 0.60 AND gap <= 0.10            -> QUARANTINE + LLM
 *       LLM malicious                       -> BLOCK (file deleted, email)
 *       LLM suspicious                      -> QUARANTINE (email, admin decides)
 *       LLM benign                          -> RELEASE + cache benign
 *       LLM timeout/uncertain               -> QUARANTINE (email)  [fail-safe]
 *   mean < 0.60                             -> PASS + cache benign
 *
 * Rationale for mean over max: a single high score with a low partner is
 * usually one model overfitting on a feature the other model didn't see.
 * Requiring both models to agree at the mean is a stricter signal that
 * something is actually wrong, and reduces single-model false positives.
 *
 * @package Smart_IDS
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Smart_IDS_Decision {

	/**
	 * Files that must NEVER be auto-quarantined or auto-deleted, regardless of
	 * ML/LLM verdict. Drift on these is alerted via email + admin UI but the
	 * file itself is left alone — the admin decides what to do.
	 *
	 * Why: a false-positive on wp-config.php or wp-load.php takes the whole site
	 * down. The cost of one undetected webshell at one of these exact paths
	 * (vanishingly unlikely, since attackers don't typically overwrite core
	 * bootstrap files) is dwarfed by the cost of self-destruction.
	 *
	 * Match is by suffix against the absolute path, so 'wp-config.php' matches
	 * 'ABSPATH/wp-config.php' but not 'ABSPATH/themes/foo/wp-config.php' (which
	 * would be unusual and worth quarantining).
	 */
	const PROTECTED_SUFFIXES = array(
		'/wp-config.php',
		'/wp-load.php',
		'/wp-settings.php',
		'/wp-blog-header.php',
		'/wp-cron.php',
		'/.htaccess',
		'/.user.ini',
	);

	/**
	 * Directory prefixes whose ENTIRE contents are protected (e.g. our own
	 * plugin — we should never quarantine our own files).
	 */
	const PROTECTED_PREFIXES = array(
		'/wp-content/plugins/smart-ids/',
		'/wp-content/smart-ids-data/',
		'/wp-content/mu-plugins/',
	);

	public static function is_protected_path( string $file_path ): bool {
		$file_path = wp_normalize_path( $file_path );
		foreach ( self::PROTECTED_SUFFIXES as $sfx ) {
			if ( substr( $file_path, -strlen( $sfx ) ) === $sfx ) {
				return true;
			}
		}
		foreach ( self::PROTECTED_PREFIXES as $pfx ) {
			if ( false !== strpos( $file_path, $pfx ) ) {
				return true;
			}
		}
		return false;
	}

	public static function instance() {
		return new self();
	}

	public function init(): void {}

	public static function evaluate( array $ml_result ): array {
		$classification = $ml_result['classification'] ?? array();
		$checks         = $classification['checks'] ?? array();
		$ml_details     = $classification['ml_details'] ?? array();

		$rf = (float) ( $ml_result['rf_score'] ?? $ml_details['rf_score'] ?? 0.0 );
		$ng = (float) ( $ml_result['ng_score'] ?? $ml_details['ngram_score'] ?? 0.0 );

		$chain     = (bool) ( $checks['chains'] ?? false );
		$whitelist = (bool) ( $checks['whitelist'] ?? false );
		$mean      = ( $rf + $ng ) / 2.0;
		$gap       = abs( $rf - $ng );

		$base = array(
			'rf' => $rf, 'ng' => $ng, 'mean' => $mean, 'gap' => $gap,
			'chain' => $chain, 'whitelist' => $whitelist,
		);

		if ( $whitelist ) {
			return array_merge( $base, array( 'action' => 'pass', 'route' => 'whitelist', 'needs_llm' => false ) );
		}
		if ( $chain ) {
			return array_merge( $base, array( 'action' => 'block', 'route' => 'chain_detector', 'needs_llm' => false ) );
		}
		if ( $rf >= 0.85 && $ng >= 0.85 ) {
			return array_merge( $base, array( 'action' => 'block', 'route' => 'ml_strong_agree', 'needs_llm' => false ) );
		}
		if ( $mean >= 0.85 && $gap <= 0.10 ) {
			return array_merge( $base, array( 'action' => 'block', 'route' => 'ml_close_confidence', 'needs_llm' => false ) );
		}
		if ( $mean >= 0.60 && $gap <= 0.10 ) {
			return array_merge( $base, array( 'action' => 'quarantine', 'route' => 'ml_gray_zone', 'needs_llm' => true ) );
		}
		return array_merge( $base, array( 'action' => 'pass', 'route' => 'ml_below_threshold', 'needs_llm' => false ) );
	}

	/**
	 * Apply the decision: write blocklist row, quarantine/unlink file, consult LLM, notify, sync.
	 *
	 * @param array  $ml_result ML engine response.
	 * @param string $file_path Absolute path to file.
	 * @param string $file_hash SHA-256.
	 * @param string $ip        Source IP for blocklist record.
	 * @param string $source    Origin tag for decision label (fim|layer0|rest|zip).
	 * @return array Summary including final_action and bl_id.
	 */
	public static function apply( array $ml_result, string $file_path, string $file_hash, string $ip = '', string $source = '' ): array {
		$d = self::evaluate( $ml_result );

		if ( 'pass' === $d['action'] ) {
			self::update_verdict_cache( $file_hash, 'benign', $d['mean'] );
			return array_merge( $d, array( 'final_action' => 'pass', 'bl_id' => 0 ) );
		}

		global $wpdb;
		$bl_table = $wpdb->prefix . 'sids_blocklist';

		// Protected-path short-circuit. Critical bootstrap files and our own
		// plugin dir are never auto-quarantined; we record an alert row and
		// email instead. The admin then decides whether the flagged drift is
		// legitimate (a manual edit) or genuinely hostile.
		if ( self::is_protected_path( $file_path ) ) {
			$label = ( $source ? $source . '_' : '' ) . 'protected_' . $d['route'];
			$wpdb->insert( $bl_table, array(
				'file_path'  => $file_path,
				'file_hash'  => $file_hash,
				'status'     => 'protected_alert',
				'rf_score'   => $d['rf'],
				'ng_score'   => $d['ng'],
				'decision'   => $label,
				'ip_address' => $ip,
			), array( '%s', '%s', '%s', '%f', '%f', '%s', '%s' ) ); // phpcs:ignore
			$bl_id = (int) $wpdb->insert_id;

			self::update_verdict_cache( $file_hash, 'suspicious', $d['mean'] );

			// Optional LLM second opinion. Off by default — only enabled when
			// the admin has explicitly accepted that the LLM provider will see
			// (credential-redacted) wp-config / .env / plugin source. When on,
			// the verdict + reasoning is embedded in the alert email and the
			// log event below.
			$llm_verdict = '';
			$llm_reason  = '';
			if ( get_option( 'smart_ids_llm_analyze_protected', false ) ) {
				$llm = Smart_IDS::instance()->get_llm_client();
				if ( $llm && $llm->is_enabled() ) {
					$llm_result  = $llm->verify( $file_path, true ); // bypass path allowlist (admin opted in)
					$llm_verdict = (string) ( $llm_result['verdict'] ?? 'uncertain' );
					$llm_reason  = (string) ( $llm_result['reason']  ?? '' );
				}
			}

			$log_details = array(
				'file'         => $file_path,
				'rf'           => $d['rf'],
				'ng'           => $d['ng'],
				'would_route'  => $d['route'],
				'would_action' => $d['action'],
				'source'       => $source,
				'note'         => 'Auto-quarantine skipped: path is on PROTECTED list. Manual review required.',
			);
			if ( '' !== $llm_verdict ) {
				$log_details['llm_verdict'] = $llm_verdict;
				$log_details['llm_reason']  = $llm_reason;
			}
			self::log_event( 'PROTECTED_FILE_ALERT', 7, $log_details, $ip );

			$notif = Smart_IDS::instance()->get_notifications();
			if ( $notif && method_exists( $notif, 'send_quarantine_alert_with_reason' ) ) {
				$base = sprintf(
					'PROTECTED critical file flagged by ML (RF=%0.2f NG=%0.2f, route=%s). File was NOT auto-quarantined to prevent site outage.',
					$d['rf'], $d['ng'], $d['route']
				);
				if ( '' !== $llm_verdict ) {
					$base .= sprintf( "\n\nLLM second opinion: %s\nLLM reasoning: %s", strtoupper( $llm_verdict ), $llm_reason );
				} else {
					$base .= "\n\nReview the change and either restore from backup or whitelist if the edit was legitimate.";
				}
				$notif->send_quarantine_alert_with_reason( $file_path, $d['rf'], $d['ng'], $bl_id, 'protected', $base );
			}

			self::sync_blocklist();
			return array_merge( $d, array(
				'final_action' => 'alert_only',
				'bl_id'        => $bl_id,
				'protected'    => true,
				'llm_verdict'  => $llm_verdict,
				'llm_reason'   => $llm_reason,
			) );
		}
		$status   = 'block' === $d['action'] ? 'pending_block' : 'pending_quarantine';
		$label    = ( $source ? $source . '_' : '' ) . $d['route'];

		$wpdb->insert( $bl_table, array(
			'file_path'  => $file_path,
			'file_hash'  => $file_hash,
			'status'     => $status,
			'rf_score'   => $d['rf'],
			'ng_score'   => $d['ng'],
			'decision'   => $label,
			'ip_address' => $ip,
		), array( '%s', '%s', '%s', '%f', '%f', '%s', '%s' ) ); // phpcs:ignore
		$bl_id = (int) $wpdb->insert_id;

		$notif = Smart_IDS::instance()->get_notifications();

		if ( 'block' === $d['action'] ) {
			$requires_confirm = (bool) get_option( 'smart_ids_block_requires_confirm', false );

			if ( $requires_confirm ) {
				// Hold mode: do NOT touch the file on disk. Layer 0 will still
				// 404 every HTTP request to it because the path is already in
				// blocklist.json via sync_blocklist() below — so the attacker
				// can't execute it. The admin reviews from the Action Required
				// table and clicks Confirm Block (→ quarantine_file) or Release
				// (→ wipe the row).
				self::update_verdict_cache( $file_hash, 'malicious', $d['mean'] );
				self::log_event( 'ML_BLOCK_HELD', 8, array( 'file' => $file_path, 'rf' => $d['rf'], 'ng' => $d['ng'], 'route' => $d['route'], 'source' => $source, 'awaiting_confirm' => true ), $ip );
				self::log_attack( 'ML_BLOCK', $file_path, array( 'rf' => $d['rf'], 'ng' => $d['ng'], 'route' => $d['route'], 'source' => $source, 'bl_id' => $bl_id, 'held_for_confirm' => true ), $ip );
				if ( $notif ) {
					$notif->send_block_alert( $file_path, $d['rf'], $d['ng'], $bl_id );
				}
				self::sync_blocklist();
				return array_merge( $d, array( 'final_action' => 'block_held', 'bl_id' => $bl_id, 'awaiting_confirm' => true ) );
			}

			// Default (auto-block): stash the content as a .smartids-quarantine
			// shadow BEFORE deleting the live file. This keeps the original
			// bytes available for the XAI Forensics Lab — radar / 58-feature
			// view / LLM re-run / code viewer all read from the shadow.
			// Without this, blocked files vanish from disk and the admin can
			// no longer inspect WHY they were blocked. The shadow is base64-
			// encoded, refuses to execute, and is gated by the data-dir
			// .htaccess Deny rule.
			Smart_IDS_Quarantine::quarantine_file( $file_path, $file_hash );
			// quarantine_file() already unlinks the original after stashing,
			// so we don't need a separate @unlink here.
			self::update_verdict_cache( $file_hash, 'malicious', $d['mean'] );
			self::log_event( 'ML_BLOCK', 8, array( 'file' => $file_path, 'rf' => $d['rf'], 'ng' => $d['ng'], 'route' => $d['route'], 'source' => $source ), $ip );
			self::log_attack( 'ML_BLOCK', $file_path, array( 'rf' => $d['rf'], 'ng' => $d['ng'], 'route' => $d['route'], 'source' => $source, 'bl_id' => $bl_id ), $ip );
			if ( $notif ) {
				$notif->send_block_alert( $file_path, $d['rf'], $d['ng'], $bl_id );
			}
			self::sync_blocklist();
			return array_merge( $d, array( 'final_action' => 'block', 'bl_id' => $bl_id ) );
		}

		// Quarantine path (mean >= 0.60, not blocked outright).
		Smart_IDS_Quarantine::quarantine_file( $file_path, $file_hash );
		self::update_verdict_cache( $file_hash, 'suspicious', $d['mean'] );
		// A quarantine IS an attack we blocked from executing — count it.
		self::log_attack( 'ML_QUARANTINE', $file_path, array( 'rf' => $d['rf'], 'ng' => $d['ng'], 'route' => $d['route'], 'source' => $source, 'bl_id' => $bl_id ), $ip );

		$llm        = Smart_IDS::instance()->get_llm_client();
		$llm_verdict = 'unavailable';
		$llm_reason  = '';

		if ( $llm && $llm->is_enabled() ) {
			$llm_result = $llm->verify( $file_path );
			$llm_verdict = isset( $llm_result['verdict'] ) ? (string) $llm_result['verdict'] : 'uncertain';
			$llm_reason  = isset( $llm_result['reason'] ) ? (string) $llm_result['reason'] : '';

			if ( 'benign' === $llm_verdict ) {
				Smart_IDS_Quarantine::release( $file_path );
				$wpdb->update( $bl_table, array( 'status' => 'llm_confirmed_benign', 'decision' => 'llm_benign_release' ), array( 'id' => $bl_id ) ); // phpcs:ignore
				self::update_verdict_cache( $file_hash, 'benign', $d['mean'] );
				self::log_event( 'LLM_BENIGN_RELEASE', 2, array( 'file' => $file_path, 'rf' => $d['rf'], 'ng' => $d['ng'], 'reason' => $llm_reason ), $ip );
				self::sync_blocklist();
				return array_merge( $d, array( 'final_action' => 'release', 'bl_id' => $bl_id, 'llm_verdict' => 'benign', 'llm_reason' => $llm_reason ) );
			}

			if ( 'malicious' === $llm_verdict ) {
				// Keep the .smartids-quarantine shadow on disk so the XAI
				// Forensics Lab can still show what the LLM confirmed as
				// malicious. Previously this branch unlinked the shadow,
				// erasing all forensic context the moment the LLM ruled.
				// Live file is already gone (quarantine_file ran before LLM).
				$wpdb->update( $bl_table, array( 'status' => 'llm_block', 'decision' => 'llm_malicious_block' ), array( 'id' => $bl_id ) ); // phpcs:ignore
				self::update_verdict_cache( $file_hash, 'malicious', $d['mean'] );
				self::log_event( 'LLM_MALICIOUS_BLOCK', 8, array( 'file' => $file_path, 'rf' => $d['rf'], 'ng' => $d['ng'], 'reason' => $llm_reason ), $ip );
				self::log_attack( 'LLM_MALICIOUS_BLOCK', $file_path, array( 'rf' => $d['rf'], 'ng' => $d['ng'], 'llm_reason' => $llm_reason, 'bl_id' => $bl_id ), $ip );
				if ( $notif ) {
					$notif->send_block_alert_with_reason( $file_path, $d['rf'], $d['ng'], $llm_reason, $bl_id );
				}
				self::sync_blocklist();
				return array_merge( $d, array( 'final_action' => 'block', 'bl_id' => $bl_id, 'llm_verdict' => 'malicious', 'llm_reason' => $llm_reason ) );
			}

			// 'suspicious' or 'uncertain' (timeout, schema fail, API error) → fail-safe quarantine + email.
			$wpdb->update( $bl_table, array( 'status' => 'pending_quarantine', 'decision' => 'llm_' . $llm_verdict ), array( 'id' => $bl_id ) ); // phpcs:ignore
			self::log_event( 'LLM_QUARANTINE_HOLD', 6, array( 'file' => $file_path, 'rf' => $d['rf'], 'ng' => $d['ng'], 'llm_verdict' => $llm_verdict, 'reason' => $llm_reason ), $ip );
			if ( $notif ) {
				$notif->send_quarantine_alert_with_reason( $file_path, $d['rf'], $d['ng'], $bl_id, $llm_verdict, $llm_reason );
			}
			self::sync_blocklist();
			return array_merge( $d, array( 'final_action' => 'quarantine', 'bl_id' => $bl_id, 'llm_verdict' => $llm_verdict, 'llm_reason' => $llm_reason ) );
		}

		// LLM disabled or unavailable → fail-safe quarantine + email.
		self::log_event( 'ML_QUARANTINE_NO_LLM', 6, array( 'file' => $file_path, 'rf' => $d['rf'], 'ng' => $d['ng'], 'source' => $source ), $ip );
		if ( $notif ) {
			$notif->send_quarantine_alert( $file_path, $d['rf'], $d['ng'], $bl_id );
		}
		self::sync_blocklist();
		return array_merge( $d, array( 'final_action' => 'quarantine', 'bl_id' => $bl_id, 'llm_verdict' => 'unavailable' ) );
	}

	/**
	 * Admin override after a release/allow: cache the file's content hash as
	 * benign (and re-sync verdict_cache.json) so Layer 0 stops 404'ing the
	 * restored file on its hash. Without this, a released file is back on disk
	 * but still blocked at Layer 0 via the cached malicious verdict. The
	 * LLM-benign-release path already does this inline; this exposes the same
	 * effect to the admin allow/release endpoints.
	 */
	public static function whitelist_verdict( string $file_hash ): void {
		if ( '' !== $file_hash ) {
			self::update_verdict_cache( $file_hash, 'benign', 0.0 );
		}
	}

	private static function update_verdict_cache( string $hash, string $verdict, float $score ): void {
		global $wpdb;
		$wpdb->replace( $wpdb->prefix . 'sids_verdict_cache', array(
			'file_hash' => $hash, 'verdict' => $verdict, 'score' => $score,
		), array( '%s', '%s', '%f' ) ); // phpcs:ignore
		$interceptor = Smart_IDS::instance()->get_interceptor();
		if ( $interceptor && method_exists( $interceptor, 'sync_verdict_cache_json' ) ) {
			$interceptor->sync_verdict_cache_json();
		}
	}

	private static function sync_blocklist(): void {
		$interceptor = Smart_IDS::instance()->get_interceptor();
		if ( $interceptor && method_exists( $interceptor, 'sync_blocklist_json' ) ) {
			$interceptor->sync_blocklist_json();
		}
	}

	/**
	 * Record a row in sids_attack_log so the Dashboard's "Attacks Blocked (24h)"
	 * counter (and all attack-feed exports) include ML / LLM / FIM blocks.
	 * Without this, only WAF / brute-force / honey-token blocks were counted.
	 *
	 * @param string $attack_type  e.g. 'ML_BLOCK', 'LLM_BLOCK', 'FIM_NEW_BLOCK'
	 * @param string $file_path    full path to the file that was blocked
	 * @param array  $details      arbitrary metadata (rf, ng, route, source, …)
	 * @param string $ip           attacker IP if known, '' otherwise
	 */
	private static function log_attack( string $attack_type, string $file_path, array $details, string $ip ): void {
		global $wpdb;
		$details['file'] = $file_path;
		$wpdb->insert( $wpdb->prefix . 'sids_attack_log', array(
			'time'        => current_time( 'mysql' ),
			'attack_type' => $attack_type,
			'ip_address'  => $ip,
			'details'     => wp_json_encode( $details ),
		), array( '%s', '%s', '%s', '%s' ) ); // phpcs:ignore
	}

	private static function log_event( string $type, int $severity, array $details, string $ip ): void {
		global $wpdb;
		$wpdb->insert( $wpdb->prefix . 'sids_logs', array(
			'time'       => current_time( 'mysql' ),
			'event_type' => $type,
			'severity'   => $severity,
			'details'    => wp_json_encode( $details ),
			'ip_address' => $ip ?: Smart_IDS_Utils::get_client_ip(),
		) ); // phpcs:ignore
	}
}
