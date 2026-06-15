<?php
/**
 * Smart-IDS File Integrity Monitor
 *
 * Check A (WP core MD5) + Check B (local SHA-256 baseline).
 * Full-tree scanner with auto-baseline hooks and LLM benign release.
 *
 * @package Smart_IDS
 * @since 1.0.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Smart_IDS_FIM {

	private static $instance = null;
	/** Per-scan budget. 0 = unlimited (truly global FIM). */
	const MAX_FILES_PER_SCAN = 0;
	const LOCK_OPTION = 'smart_ids_fim_scan_lock';
	const LOCK_TTL    = 600; // 10 min — auto-release if a scan crashes

	/** Extensions whose drift dispatches to the ML engine for verdict. */
	private static $exec_extensions = array( 'php', 'phtml', 'phar', 'pht', 'phps', 'php3', 'php4', 'php5', 'php7', 'php8' );

	/** Code / config files we hash but don't ML-classify — drift triggers a log + admin alert only. */
	private static $code_extensions = array( 'js', 'mjs', 'cjs', 'ts', 'jsx', 'tsx', 'json', 'xml', 'yml', 'yaml', 'css', 'scss', 'less', 'sh', 'bash', 'zsh', 'py', 'rb', 'pl', 'sql', 'ini', 'conf', 'cfg', 'htaccess' );

	/** Bare filenames that are always worth tracking even with unknown extensions. */
	private static $special_filenames = array( '.htaccess', '.env', '.env.local', '.env.production', '.user.ini', 'wp-config.php', 'robots.txt', 'sitemap.xml', 'composer.json', 'composer.lock', 'package.json', 'package-lock.json' );

	private function should_hash_file( $file ): bool {
		// PHP-only policy. Drift on any executable PHP variant gets dispatched to
		// the ML engine. Non-PHP files (.js, .css, .htaccess, etc.) are not hashed
		// or tracked — focus on the actual execution surface.
		// Opt-in: setting smart_ids_fim_scope=comprehensive hashes literally every
		// file regardless of type (for polyglot-attack coverage).
		$mode = (string) get_option( 'smart_ids_fim_scope', 'php_only' );
		if ( 'comprehensive' === $mode ) {
			return true;
		}
		return in_array( strtolower( $file->getExtension() ), self::$exec_extensions, true );
	}

	private function is_executable_extension( string $extension ): bool {
		return in_array( strtolower( $extension ), self::$exec_extensions, true );
	}

	private function take_scan_lock(): bool {
		$now    = time();
		$locked = (int) get_option( self::LOCK_OPTION, 0 );
		if ( $locked && ( $now - $locked ) < self::LOCK_TTL ) {
			return false; // someone else is scanning, bail
		}
		update_option( self::LOCK_OPTION, $now, false );
		return true;
	}

	private function release_scan_lock(): void {
		delete_option( self::LOCK_OPTION );
	}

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
		add_filter( 'cron_schedules', array( $this, 'register_fim_schedule' ) );
		add_action( 'update_option_smart_ids_fim_interval_seconds', array( $this, 'on_interval_changed' ), 10, 2 );
		add_action( 'update_option_smart_ids_fim_cron_mode',        array( $this, 'on_interval_changed' ), 10, 2 );

		$cron_mode = get_option( 'smart_ids_fim_cron_mode', 'system_cron' );
		if ( 'wp_cron' === $cron_mode ) {
			add_action( 'smart_ids_fim_cron_hook', array( $this, 'run_full_scan' ) );
			if ( ! wp_next_scheduled( 'smart_ids_fim_cron_hook' ) ) {
				wp_schedule_event( time(), 'sids_fim_interval', 'smart_ids_fim_cron_hook' );
			}
		} else {
			wp_clear_scheduled_hook( 'smart_ids_fim_cron_hook' );
		}

		add_action( 'activated_plugin', array( $this, 'baseline_directory' ) );
		add_action( 'deactivated_plugin', array( $this, 'baseline_directory' ) );
		add_action( 'upgrader_process_complete', array( $this, 'on_upgrade_complete' ), 10, 2 );
		add_action( 'switch_theme', array( $this, 'baseline_directory' ) );
		add_action( '_core_updated_successfully', array( $this, 'baseline_directory' ) );
	}

	/**
	 * Register `sids_fim_interval` as a WP-cron schedule whose period is
	 * driven by the admin-tunable smart_ids_fim_interval_seconds option.
	 * Clamped to [60, 86400] so a typo can't disable scanning or hammer
	 * the host. Default 60s preserves prior behavior.
	 */
	public function register_fim_schedule( $schedules ) {
		$seconds = (int) get_option( 'smart_ids_fim_interval_seconds', 60 );
		$seconds = max( 60, min( 86400, $seconds ) );
		$schedules['sids_fim_interval'] = array(
			'interval' => $seconds,
			'display'  => sprintf( __( 'Smart-IDS FIM: every %d seconds', 'smart-ids' ), $seconds ),
		);
		return $schedules;
	}

	/**
	 * When the admin changes the interval or cron mode, drop the existing
	 * scheduled event and re-create it so the new period takes effect on
	 * the next tick instead of waiting for the previously-scheduled run.
	 */
	public function on_interval_changed( $old_value, $new_value ): void {
		if ( $old_value === $new_value ) { return; }
		wp_clear_scheduled_hook( 'smart_ids_fim_cron_hook' );
		if ( 'wp_cron' === get_option( 'smart_ids_fim_cron_mode', 'system_cron' ) ) {
			wp_schedule_event( time() + 30, 'sids_fim_interval', 'smart_ids_fim_cron_hook' );
		}
	}

	/** How many previous WP versions to walk when classifying a Check A mismatch. */
	const OLDER_VERSIONS_LOOKBACK = 40;

	public function get_core_checksums(): array {
		global $wp_version, $wp_local_package;
		$locale = $wp_local_package ?? get_locale();
		return $this->get_core_checksums_for_version( $wp_version, $locale );
	}

	/**
	 * Per-version checksum fetcher with 12-hour transient cache.
	 * Returns [] on any error (network failure, 404, malformed JSON) so the
	 * caller naturally falls through to the next candidate version.
	 */
	public function get_core_checksums_for_version( string $version, string $locale ): array {
		$key = 'sids_core_checksums_' . $version . '_' . $locale;
		$cached = get_transient( $key );
		if ( false !== $cached ) {
			return is_array( $cached ) ? $cached : array();
		}

		$url      = 'https://api.wordpress.org/core/checksums/1.0/?version=' . rawurlencode( $version ) . '&locale=' . rawurlencode( $locale );
		$response = wp_remote_get( $url, array( 'timeout' => 10 ) );
		if ( is_wp_error( $response ) || 200 !== wp_remote_retrieve_response_code( $response ) ) {
			// Cache the negative answer for 1 hour so we don't hammer the API
			// on every scan tick when a version just doesn't exist.
			set_transient( $key, array(), HOUR_IN_SECONDS );
			return array();
		}
		$body = json_decode( wp_remote_retrieve_body( $response ), true );
		if ( isset( $body['checksums'] ) && is_array( $body['checksums'] ) ) {
			set_transient( $key, $body['checksums'], 12 * HOUR_IN_SECONDS );
			return $body['checksums'];
		}
		set_transient( $key, array(), HOUR_IN_SECONDS );
		return array();
	}

	/**
	 * Returns the N most-recent WP versions strictly older than the running one.
	 * Uses api.wordpress.org/core/stable-check/1.0/ (a flat map version → status)
	 * as the source of truth. Result is cached for a week so the API gets called
	 * at most weekly even on busy sites.
	 */
	public function get_recent_versions( int $max = self::OLDER_VERSIONS_LOOKBACK ): array {
		$cache_key = 'sids_recent_wp_versions';
		$cached = get_transient( $cache_key );
		if ( is_array( $cached ) ) {
			return array_slice( $cached, 0, $max );
		}

		$resp = wp_remote_get( 'https://api.wordpress.org/core/stable-check/1.0/', array( 'timeout' => 10 ) );
		if ( is_wp_error( $resp ) || 200 !== wp_remote_retrieve_response_code( $resp ) ) {
			set_transient( $cache_key, array(), HOUR_IN_SECONDS );
			return array();
		}
		$all = json_decode( wp_remote_retrieve_body( $resp ), true );
		if ( ! is_array( $all ) ) {
			set_transient( $cache_key, array(), HOUR_IN_SECONDS );
			return array();
		}

		global $wp_version;
		$older = array();
		foreach ( array_keys( $all ) as $v ) {
			if ( version_compare( $v, $wp_version, '<' ) ) {
				$older[] = $v;
			}
		}
		usort( $older, 'version_compare' );
		$older = array_reverse( $older ); // newest-first

		set_transient( $cache_key, $older, WEEK_IN_SECONDS );
		return array_slice( $older, 0, $max );
	}

	/**
	 * Given a file path + its actual MD5 that didn't match the current core
	 * manifest, walk back through up to OLDER_VERSIONS_LOOKBACK previous WP
	 * versions and return the first version whose manifest has the same hash
	 * for this path. Returns '' if no older version matches either.
	 */
	public function match_against_older_versions( string $rel_path, string $actual_md5, string $locale ): string {
		foreach ( $this->get_recent_versions() as $v ) {
			$manifest = $this->get_core_checksums_for_version( $v, $locale );
			if ( empty( $manifest ) ) {
				continue;
			}
			if ( isset( $manifest[ $rel_path ] ) && $manifest[ $rel_path ] === $actual_md5 ) {
				return $v;
			}
		}
		return '';
	}

	public function run_full_scan(): void {
		if ( ! $this->take_scan_lock() ) {
			// A scan is already in progress (or crashed within the TTL). Skip this cron tick.
			return;
		}
		try {
			$this->run_full_scan_inner();
		} finally {
			$this->release_scan_lock();
		}
	}

	private function run_full_scan_inner(): void {
		global $wpdb;
		$hash_table  = $wpdb->prefix . 'sids_fim_hashes';
		$block_table = $wpdb->prefix . 'sids_blocklist';
		$scan_count  = 0;
		$instrument  = class_exists( 'Smart_IDS_Scan_Status' );
		$findings    = array( 'check_a_mismatches' => 0, 'check_b_new' => 0, 'check_b_drift' => 0, 'noncode_drift' => 0, 'files_scanned' => 0 );
		$cap         = self::MAX_FILES_PER_SCAN > 0 ? self::MAX_FILES_PER_SCAN : PHP_INT_MAX;
		// Is the baseline already established? On the very first scan it's empty
		// and EVERY file looks "new" — we must not flag those as recently-added
		// (it's just initial population). Captured once, before Check B grows it.
		$baseline_established = ( (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$hash_table}" ) > 50 ); // phpcs:ignore

		if ( $instrument ) {
			Smart_IDS_Scan_Status::start( 'fim_scan', 0, __( 'Loading WP core checksums', 'smart-ids' ) );
		}

		// Check A: Golden Image (WP Core — PHP only, by definition of api.wordpress.org/core/checksums)
		global $wp_version, $wp_local_package;
		$current_version = $wp_version;
		$locale          = $wp_local_package ?? get_locale();
		$core_checksums = $this->get_core_checksums();
		// Pre-warm the older-version manifests so the per-file lookup loop
		// doesn't pay the API cost on the first mismatch. Cached for 12h.
		foreach ( $this->get_recent_versions() as $_v ) {
			$this->get_core_checksums_for_version( $_v, $locale );
		}
		if ( $instrument ) {
			Smart_IDS_Scan_Status::step( 'fim_scan', __( 'Check A — Golden Image', 'smart-ids' ), 0, count( $core_checksums ), sprintf( '%d core files to verify', count( $core_checksums ) ) );
		}
		// Per-file Check-A drift state (sha256 per path), so a given file's drift
		// is logged/notified ONCE per state-change instead of every scan. Without
		// this an outdated core re-logs the same findings every minute (the log
		// grew to ~700k rows). Rebuilt from this scan, so fixed files self-prune.
		$checka_prev = (array) get_option( 'smart_ids_fim_checka_state', array() );
		$checka_new  = array();
		if ( ! empty( $core_checksums ) ) {
			foreach ( $core_checksums as $file => $expected_md5 ) {
				if ( ! str_ends_with( $file, '.php' ) ) continue;
				$path = ABSPATH . $file;
				if ( ! file_exists( $path ) ) continue;
				if ( $scan_count >= $cap ) break;
				$scan_count++;
				if ( $instrument && 0 === $scan_count % 50 ) {
					Smart_IDS_Scan_Status::step( 'fim_scan', __( 'Check A — Golden Image', 'smart-ids' ), $scan_count, count( $core_checksums ), $file );
				}
				$actual_md5 = md5_file( $path );
				if ( $actual_md5 !== $expected_md5 ) {
					$hash = hash_file( 'sha256', $path );
					// Before flagging as suspicious drift, see if the file matches
					// ANY of the previous N WP versions' canonical hash for this
					// exact path. If yes → "outdated, not modified" (informational).
					// If no  → genuine drift, dispatch to ML for malware judgment.
					$older_match = $this->match_against_older_versions( $file, $actual_md5, $locale );

					// Record this file's current drift state — hash + the status the
					// FIM table needs — so the table reads CURRENT core drift from
					// this durable option, not the de-duplicated/purgeable event log.
					// We only log/notify when the state CHANGED since the last scan.
					// The compare tolerates the legacy scalar-hash form.
					$prev           = $checka_prev[ $path ] ?? null;
					$prev_hash      = is_array( $prev ) ? ( $prev['hash'] ?? '' ) : (string) $prev;
					$checka_changed = ( $prev_hash !== $hash );

					if ( '' !== $older_match ) {
						// Known-good content from an older WP version (informational).
						$checka_new[ $path ] = array( 'hash' => $hash, 'code' => 'outdated', 'label' => 'OUTDATED CORE', 'rank' => 2, 'time' => current_time( 'mysql' ) );
						if ( $checka_changed ) {
							$this->log_event( 'FIM_CHECK_A_OLDER_VERSION', 3, array(
								'file'          => $path,
								'current_ver'   => $current_version,
								'matched_ver'   => $older_match,
								'actual_md5'    => $actual_md5,
								'actual_sha256' => $hash,
								'note'          => sprintf( 'Hash matches WP %s — file is outdated, not modified.', $older_match ),
							), '' );
							$notif = Smart_IDS::instance()->get_notifications();
							if ( $notif && $notif->should_send( 'fim_outdated', $path ) ) {
								$notif->email_admin(
									__( 'WP core file is outdated', 'smart-ids' ),
									sprintf( __( "Core file matches the hash from a previous WP release (no malicious modification):\n\n%s\n\nCurrent install version: %s\nFile's actual version:   %s\n\nFix: wp core download --version=%s --force --skip-content", 'smart-ids' ), $path, $current_version, $older_match, $current_version )
								);
							}
						}
						// No ML dispatch — we already know what this is.
					} else {
						// No older version matches either → unknown drift.
						$checka_new[ $path ] = array( 'hash' => $hash, 'code' => 'core_mismatch', 'label' => 'WP CORE MISMATCH', 'rank' => 3, 'time' => current_time( 'mysql' ) );
						if ( $checka_changed ) {
							$this->log_event( 'FIM_CHECK_A_MISMATCH', 6, array(
								'file'          => $path,
								'expected_md5'  => $expected_md5,
								'actual_md5'    => $actual_md5,
								'actual_sha256' => $hash,
								'checked_older' => self::OLDER_VERSIONS_LOOKBACK,
								'note'          => 'Hash differs from current AND ' . self::OLDER_VERSIONS_LOOKBACK . ' previous WP versions — likely manually modified.',
							), '' );
							$notif = Smart_IDS::instance()->get_notifications();
							if ( $notif && $notif->should_send( 'fim_core_mismatch', $path ) ) {
								$notif->email_admin(
									__( 'WP core file checksum mismatch (no version matched)', 'smart-ids' ),
									sprintf( __( "Core file does NOT match the current WP version or any of the last %d releases.\nThis is the kind of drift that warrants investigation.\n\n%s\n\nExpected MD5 (current %s): %s\nActual MD5:                   %s\nActual SHA-256:                %s\n\nReview in Threats → FIM filter.", 'smart-ids' ), self::OLDER_VERSIONS_LOOKBACK, $path, $current_version, $expected_md5, $actual_md5, $hash )
								);
							}
						}
						// Drift dispatch keeps its own blocklist dedupe, so it runs
						// regardless of the log gate above.
						$already = $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$block_table} WHERE file_hash = %s AND status != 'released'", $hash ) ); // phpcs:ignore
						if ( ! $already ) {
							$this->dispatch_quarantine_or_block( $path, $hash );
							$findings['check_a_mismatches']++;
						}
					}
				}
			}
			// Persist this scan's Check-A drift state. Files that no longer drift
			// are pruned automatically (we only store what drifted now), so the
			// map stays tiny and the same findings stop re-logging each scan.
			// Inside the checksums guard, so an API fetch failure never wipes it.
			update_option( 'smart_ids_fim_checka_state', $checka_new, false );
		}

		// Check B: Local Baseline (every interesting file under the configured scan paths).
		foreach ( $this->get_scan_paths() as $path_info ) {
			$dir       = $path_info['path'];
			$recursive = $path_info['recursive'];
			if ( ! is_dir( $dir ) ) {
				continue;
			}
			if ( $instrument ) {
				Smart_IDS_Scan_Status::step( 'fim_scan', sprintf( __( 'Check B — %s', 'smart-ids' ), basename( rtrim( $dir, '/' ) ) ), $scan_count, 0, $dir );
			}
			$iter = $this->build_iterator( $dir, $recursive );
			foreach ( $iter as $file ) {
				if ( ! $file->isFile() || ! $this->should_hash_file( $file ) ) {
					continue;
				}
				$path = $file->getPathname();
				if ( $this->should_skip_path( $path ) ) {
					continue;
				}
				if ( $scan_count >= $cap ) {
					break 2;
				}
				$scan_count++;
				if ( $instrument && 0 === $scan_count % 100 ) {
					Smart_IDS_Scan_Status::step( 'fim_scan', sprintf( __( 'Check B — %s', 'smart-ids' ), basename( rtrim( $dir, '/' ) ) ), $scan_count, 0, $path );
				}
				$hash     = hash_file( 'sha256', $path );
				$expected = $wpdb->get_var( $wpdb->prepare( "SELECT expected_hash FROM {$hash_table} WHERE file_path = %s", $path ) ); // phpcs:ignore

				if ( null === $expected ) {
					// A new PHP file appeared outside the legitimate-baseline hooks
					// (activated_plugin / upgrader_process_complete / switch_theme).
					// Treat it as suspicious: dispatch to the ML engine. If ML says
					// benign, fall through to baseline it. If ML says malicious,
					// Decision::apply quarantines/blocks and we DON'T add the
					// malicious hash to the baseline.
					$is_code = $this->is_executable_extension( $file->getExtension() );
					if ( $is_code ) {
						$ml = Smart_IDS::instance()->get_ml_client();
						if ( $ml ) {
							$content   = (string) @file_get_contents( $path );
							$ml_result = $ml->analyze( $path, $content );
							if ( ! isset( $ml_result['error'] ) ) {
								$decision = Smart_IDS_Decision::evaluate( $ml_result );
								if ( 'pass' !== $decision['action'] ) {
									// Log a dedicated event so the path appears in
									// the FIM Baseline table even though we never
									// add the malicious content to sids_fim_hashes.
									// Without this, blocked-on-arrival files were
									// permanently invisible in Layer 1.
									$this->log_event( 'FIM_CHECK_B_NEW_BLOCKED', 8, array(
										'file'    => $path,
										'hash'    => $hash,
										'action'  => $decision['action'],
										'route'   => $decision['route'] ?? '',
										'rf'      => $decision['rf']    ?? 0,
										'ng'      => $decision['ng']    ?? 0,
										'note'    => 'New PHP file appeared and was blocked at arrival by ML.',
									), '' );
									Smart_IDS_Decision::apply( $ml_result, $path, $hash, '', 'fim_new' );
									$findings['check_b_new_blocked'] = ( $findings['check_b_new_blocked'] ?? 0 ) + 1;
									continue; // skip baseline write — file may have been moved/deleted
								}
							}
						}
					}
					$wpdb->replace( $hash_table, array( 'file_path' => $path, 'expected_hash' => $hash, 'last_checked' => current_time( 'mysql' ) ), array( '%s', '%s', '%s' ) ); // phpcs:ignore
					$findings['check_b_new']++;
						// Surface genuinely-new files (added after the baseline already
						// existed) so additions show in the FIM table on the next
						// scheduled scan, without the admin manually scanning. Logged
						// once per file (it's baselined above, so later scans no longer
						// see it as new). Skipped during initial baseline population.
						if ( $baseline_established ) {
							$this->log_event( 'FIM_NEW_FILE', $is_code ? 5 : 4, array(
								'file' => $path,
								'hash' => $hash,
								'kind' => $is_code ? 'php_code' : 'non_executable',
								'note' => 'New file appeared and was added to the FIM baseline (ML cleared it as benign).',
							), '' );
						}
					// Opt-in email when a NEW executable file is baselined (ML cleared it
					// as benign above; a malicious new file took the BLOCKED branch and
					// never reaches here). Non-code new files are silent.
					if ( $is_code ) {
						$notif = Smart_IDS::instance()->get_notifications();
						if ( $notif && $notif->should_send( 'fim_new_php', $path ) ) {
							$notif->email_admin(
								__( 'New PHP file added to baseline', 'smart-ids' ),
								sprintf( __( "A new PHP file appeared and was added to the FIM baseline (ML cleared it as benign).\n\n%s\n\nSHA-256: %s\n\nReview in Layer 1 → FIM Baseline if you didn't expect this file.", 'smart-ids' ), $path, $hash )
							);
						}
					}
				} elseif ( $expected !== $hash ) {
					$is_code = $this->is_executable_extension( $file->getExtension() );
					// Always log drift so the admin can browse the list of modified
					// files even when ML clears the change as benign.
					$this->log_event( $is_code ? 'FIM_CHECK_B_DRIFT' : 'FIM_NONCODE_DRIFT', 5, array(
						'file'         => $path,
						'expected_sha' => $expected,
						'actual_sha'   => $hash,
						'kind'         => $is_code ? 'php_code' : 'non_executable',
					), '' );
					if ( $is_code ) {
						$already = $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$block_table} WHERE file_hash = %s AND status != 'released'", $hash ) ); // phpcs:ignore
						if ( ! $already ) {
							$this->dispatch_quarantine_or_block( $path, $hash );
						}
						$findings['check_b_drift']++;
						// Opt-in email for ANY PHP drift (fires regardless of ML verdict).
						$notif = Smart_IDS::instance()->get_notifications();
						if ( $notif && $notif->should_send( 'fim_drift_php', $path ) ) {
							$notif->email_admin(
								__( 'PHP file modified', 'smart-ids' ),
								sprintf( __( "PHP file changed since the last FIM baseline:\n\n%s\n\nExpected SHA-256: %s\nActual   SHA-256: %s\n\nReview in Layer 1 → FIM Baseline (the drift floats to the top).", 'smart-ids' ), $path, $expected, $hash )
							);
						}
					} else {
						// Non-executable drift (config, JS, CSS, etc.) — log + alert but don't send to ML.
						$this->log_noncode_drift( $path, $hash );
						$findings['noncode_drift']++;
					}
					// Only promote the new content to the baseline if the file
					// is still on disk after dispatch. If dispatch_quarantine_
					// _or_block() decided to BLOCK or QUARANTINE, the file is
					// now in shadow and the original was unlinked — promoting
					// would silently install the malicious hash as the trusted
					// reference (and Bug 1 of the previous symptom: blocked
					// files showing as RECENT EDIT · CLEARED because the live
					// recheck saw "actual == expected" against a malicious
					// baseline). With this guard, the original baseline
					// remains intact and the drift event keeps surfacing the
					// path as MODIFIED (red) in the FIM table.
					if ( file_exists( $path ) ) {
						$wpdb->update( $hash_table, array( 'expected_hash' => $hash, 'last_checked' => current_time( 'mysql' ) ), array( 'file_path' => $path ) ); // phpcs:ignore
					}
				}
			}
		}

		if ( $instrument ) {
			$findings['files_scanned'] = $scan_count;
			Smart_IDS_Scan_Status::complete( 'fim_scan', $findings );
		}

		// Record scan-completion time. Separate from per-file last_checked because
		// on a stable site no individual file is "touched" after the initial baseline.
		// The infrastructure probe checks THIS value to know whether a scan ran recently.
		update_option( 'smart_ids_fim_last_run', current_time( 'mysql', true ), false );
	}

	private function log_noncode_drift( string $path, string $hash ): void {
		global $wpdb;
		$wpdb->insert( $wpdb->prefix . 'sids_logs', array(
			'time'       => current_time( 'mysql' ),
			'event_type' => 'FIM_NONCODE_DRIFT',
			'severity'   => 5,
			'details'    => wp_json_encode( array( 'file' => $path, 'hash' => $hash ) ),
			'ip_address' => '',
		) ); // phpcs:ignore
		$notif = Smart_IDS::instance()->get_notifications();
		if ( $notif && $notif->should_send( 'fim_drift_noncode', $path ) ) {
			$notif->email_admin(
				__( 'Non-code file changed', 'smart-ids' ),
				sprintf( __( "File modified outside expected workflow:\n\n%s\n\nSHA-256: %s\n\nNot dispatched to ML (non-executable). Review manually.", 'smart-ids' ), $path, $hash )
			);
		}
	}

	/**
	 * Directories included in Check B. ABSPATH is scanned non-recursively to
	 * Walks the entire WordPress install recursively from ABSPATH down.
	 * Combined with should_hash_file()'s PHP-only filter, this means every PHP
	 * file under the install is monitored — including wp-admin/, wp-includes/,
	 * any custom directories, and dropped files anywhere on disk. Check A
	 * (WP.org core checksum comparison) overlaps with this for core files —
	 * that's fine, the hash lookup is keyed by path so duplication is harmless.
	 */
	private function get_scan_paths(): array {
		return array(
			array( 'path' => ABSPATH, 'recursive' => true ),
		);
	}

	private function build_iterator( string $dir, bool $recursive ) {
		if ( $recursive ) {
			return new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, RecursiveDirectoryIterator::SKIP_DOTS ) );
		}
		return new DirectoryIterator( $dir );
	}

	private function should_skip_path( string $path ): bool {
		$skip_prefixes = array(
			rtrim( SMART_IDS_PLUGIN_DIR, '/' ),
			WP_CONTENT_DIR . '/smart-ids-data',
		);
		foreach ( $skip_prefixes as $prefix ) {
			if ( 0 === strpos( $path, $prefix ) ) {
				return true;
			}
		}
		return false !== strpos( $path, '.smartids-quarantine' );
	}

	public function get_system_cron_command(): string {
		// Translate the configured interval (seconds) to a crontab spec.
		// Anything ≥ 60s and ≤ a multiple of 60 maps cleanly; longer
		// intervals fall back to the closest supported crontab field
		// (every N minutes / every N hours / daily).
		$seconds = (int) get_option( 'smart_ids_fim_interval_seconds', 60 );
		$seconds = max( 60, min( 86400, $seconds ) );
		$schedule_field = '* * * * *';
		if ( $seconds >= 86400 ) {
			$schedule_field = '0 0 * * *';
		} elseif ( $seconds >= 3600 ) {
			$hours = max( 1, (int) round( $seconds / 3600 ) );
			$schedule_field = '0 */' . $hours . ' * * *';
		} elseif ( $seconds >= 60 ) {
			$minutes = max( 1, (int) round( $seconds / 60 ) );
			if ( 1 === $minutes ) {
				$schedule_field = '* * * * *';
			} else {
				$schedule_field = '*/' . $minutes . ' * * * *';
			}
		}
		return sprintf( '%s %s %sbin/fim-scan.php >/dev/null 2>&1', $schedule_field, PHP_BINARY ?: 'php', SMART_IDS_PLUGIN_DIR );
	}

	public function dispatch_quarantine_or_block( string $file_path, string $file_hash ): void {
		// Short-circuit protected paths (wp-config.php, wp-load.php, plugin
		// own files, etc.) BEFORE calling the ML. Decision::apply() would
		// have refused to quarantine them anyway, but the ML round-trip
		// itself wastes 5 seconds per minute on per-FIM-tick traffic. Log
		// the drift at sev 5 so the admin still sees the event.
		if ( class_exists( 'Smart_IDS_Decision' ) && Smart_IDS_Decision::is_protected_path( $file_path ) ) {
			$this->log_event( 'PROTECTED_FILE_DRIFT', 5, array(
				'file' => $file_path,
				'hash' => $file_hash,
				'note' => 'Drift on protected critical file — ML dispatch skipped. Manual review required.',
			), '' );
			$notif = Smart_IDS::instance()->get_notifications();
			if ( $notif && $notif->should_send( 'protected_drift', $file_path ) ) {
				$notif->email_admin(
					__( 'Protected file drifted', 'smart-ids' ),
					sprintf( __( "A PROTECTED critical file changed on disk (wp-config, wp-load, .htaccess, plugin core, …). It is never auto-quarantined, so this needs your manual review.\n\n%s\n\nSHA-256: %s\n\nInvestigate immediately — this should not change on its own.", 'smart-ids' ), $file_path, $file_hash )
				);
			}
			return;
		}

		$ml = Smart_IDS::instance()->get_ml_client();
		if ( ! $ml ) {
			return;
		}
		$content = file_exists( $file_path ) ? file_get_contents( $file_path ) : '';
		$result  = $ml->analyze( $file_path, $content );
		if ( isset( $result['error'] ) ) {
			$this->log_event( 'FIM_ML_ERROR', 4, array( 'file' => $file_path, 'error' => $result['error'] ), '' );
			return;
		}
		Smart_IDS_Decision::apply( $result, $file_path, $file_hash, Smart_IDS_Utils::get_client_ip(), 'fim' );
	}

	public function baseline_directory(): void {
		global $wpdb;
		$hash_table = $wpdb->prefix . 'sids_fim_hashes';
		foreach ( $this->get_scan_paths() as $path_info ) {
			$dir = $path_info['path'];
			if ( ! is_dir( $dir ) ) {
				continue;
			}
			$iter = $this->build_iterator( $dir, $path_info['recursive'] );
			foreach ( $iter as $file ) {
				if ( ! $file->isFile() || ! $this->should_hash_file( $file ) ) {
					continue;
				}
				$path = $file->getPathname();
				if ( $this->should_skip_path( $path ) ) {
					continue;
				}
				$hash = hash_file( 'sha256', $path );
				$wpdb->replace( $hash_table, array( 'file_path' => $path, 'expected_hash' => $hash, 'last_checked' => current_time( 'mysql' ) ), array( '%s', '%s', '%s' ) ); // phpcs:ignore
			}
		}
		$interceptor = Smart_IDS::instance()->get_interceptor();
		if ( $interceptor && method_exists( $interceptor, 'sync_fim_paths_json' ) ) {
			$interceptor->sync_fim_paths_json();
		}
	}

	public function on_upgrade_complete( $upgrader, $hook_extra ): void {
		if ( isset( $hook_extra['type'] ) && in_array( $hook_extra['type'], array( 'plugin', 'theme', 'core' ), true ) ) {
			$this->baseline_directory();
		}
	}

	public static function schedule_cron(): void {
		if ( ! wp_next_scheduled( 'smart_ids_fim_cron_hook' ) ) {
			wp_schedule_event( time(), 'sids_fim_interval', 'smart_ids_fim_cron_hook' );
		}
	}

	public static function clear_cron(): void {
		wp_clear_scheduled_hook( 'smart_ids_fim_cron_hook' );
	}

	private function log_event( string $type, int $severity, array $details, string $ip = '' ): void {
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
