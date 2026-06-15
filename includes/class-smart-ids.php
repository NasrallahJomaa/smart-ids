<?php
/**
 * Smart-IDS Core Class
 *
 * Singleton orchestrator for the 5-layer plugin.
 *
 * @package Smart_IDS
 * @since 1.0.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

require_once __DIR__ . '/class-smart-ids-utils.php';

final class Smart_IDS {

	private static $instance = null;
	private $modules = array();

	private function __construct() {}
	private function __clone() {}
	public function __wakeup() {}

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	const DB_VERSION = '1.1.1';

	public function init() {
		$this->maybe_upgrade_db();
		$this->load_modules();
		if ( is_admin() ) {
			// Defer the Layer 0 heal to admin_init. init() runs during the
			// plugin-load phase of wp-settings.php, BEFORE $wp_rewrite exists —
			// and deploy()->write_config()->get_rest_url() needs $wp_rewrite, so
			// calling it here fatals ("using_index_permalinks() on null").
			// admin_init fires later, once WordPress is fully loaded.
			add_action( 'admin_init', array( $this, 'maybe_heal_layer0' ) );
			require_once SMART_IDS_PLUGIN_DIR . 'admin/class-smart-ids-admin.php';
			Smart_IDS_Admin::instance()->init();
		}
	}

	/**
	 * Auto-heal Layer 0 deployment on admin page loads if any essential file
	 * is missing. Throttled via a 60s transient so a failing deploy doesn't
	 * thrash. Runs once per admin request maximum.
	 *
	 * Catches cases where:
	 *   - The old broken purge_all() wiped the data dir
	 *   - A UI-context (www-data) deploy couldn't overwrite root-owned files
	 *   - Someone manually deleted smart-ids-data/ contents
	 *   - .htaccess auto_prepend_file directive was removed
	 */
	public function maybe_heal_layer0(): void {
		static $checked = false;
		if ( $checked ) {
			return;
		}
		$checked = true;

		$data_dir  = WP_CONTENT_DIR . '/smart-ids-data';
		$essential = array(
			$data_dir . '/smart-ids-prepend.php',
			$data_dir . '/smart-ids-config.php',
			$data_dir . '/.htaccess',
		);
		$missing = false;
		foreach ( $essential as $path ) {
			if ( ! file_exists( $path ) ) {
				$missing = true;
				break;
			}
		}
		// Also re-deploy if the auto_prepend_file directive disappeared from .htaccess.
		if ( ! $missing ) {
			$htaccess = ABSPATH . '.htaccess';
			if ( file_exists( $htaccess ) ) {
				$contents = (string) @file_get_contents( $htaccess );
				if ( false === strpos( $contents, 'auto_prepend_file' ) ) {
					$missing = true;
				}
			}
		}
		// Re-deploy when the shipped prepend version changed, so edits to
		// smart-ids-prepend.php always reach the ACTIVE copy in smart-ids-data/
		// (that file is a copy, not the live plugin file). Without this, a
		// prepend change only takes effect on a manual "Re-deploy Layer 0" or a
		// full reactivation — which silently left the running interceptor stale.
		$stale = ( (string) get_option( 'smart_ids_layer0_deployed_version', '' ) !== SMART_IDS_VERSION );

		if ( ! $missing && ! $stale ) {
			return;
		}

		// Throttle: don't re-deploy more than once per 60s even if deploy keeps
		// failing (filesystem broken, etc.) — avoids hammering the host.
		if ( get_transient( 'smart_ids_heal_lock' ) ) {
			return;
		}
		set_transient( 'smart_ids_heal_lock', 1, 60 );

		$interceptor = $this->get_interceptor();
		if ( ! $interceptor ) {
			return;
		}
		$ok = $interceptor->deploy();
		if ( $ok ) {
			// Record the deployed version so the stale check above won't re-fire
			// until the next plugin upgrade.
			update_option( 'smart_ids_layer0_deployed_version', SMART_IDS_VERSION, false );
		}

		// Audit the heal so it shows up in the admin log.
		global $wpdb;
		$wpdb->insert( $wpdb->prefix . 'sids_logs', array(
			'time'       => current_time( 'mysql' ),
			'event_type' => $ok ? 'LAYER0_AUTOHEALED' : 'LAYER0_AUTOHEAL_FAILED',
			'severity'   => $ok ? 3 : 7,
			'details'    => wp_json_encode( array(
				'reason'  => $missing ? 'Essential Layer 0 file missing on admin request' : 'Layer 0 prepend version changed — re-synced active copy',
				'version' => SMART_IDS_VERSION,
				'user_id' => get_current_user_id(),
			) ),
			'ip_address' => Smart_IDS_Utils::get_client_ip(),
		) ); // phpcs:ignore
	}

	private function maybe_upgrade_db(): void {
		if ( get_option( 'smart_ids_db_version' ) === self::DB_VERSION ) {
			return;
		}
		self::activate(); // dbDelta re-runs the schema and adds any missing columns.
		update_option( 'smart_ids_db_version', self::DB_VERSION, false );
	}

	private function load_modules() {
		$classes = array(
			'Smart_IDS_Firewall',
			'Smart_IDS_Brute_Force',
			'Smart_IDS_HoneyToken',
			'Smart_IDS_Canary',
			'Smart_IDS_Interceptor',
			'Smart_IDS_Active_Defense',
			'Smart_IDS_FIM',
			'Smart_IDS_Deception',
			'Smart_IDS_Immutability',
			'Smart_IDS_ML_Client',
			'Smart_IDS_LLM_Client',
			'Smart_IDS_Decision',
			'Smart_IDS_Scan_Status',
			'Smart_IDS_REST',
			'Smart_IDS_Quarantine',
			'Smart_IDS_Notifications',
			'Smart_IDS_Settings',
			'Smart_IDS_Zip_Scanner',
		);
		foreach ( $classes as $class ) {
			$file = __DIR__ . '/class-smart-ids-' . str_replace( '_', '-', strtolower( preg_replace( '/^Smart_IDS_/', '', $class ) ) ) . '.php';
			if ( file_exists( $file ) ) {
				require_once $file;
				if ( method_exists( $class, 'instance' ) ) {
					$inst = $class::instance();
					if ( method_exists( $inst, 'init' ) ) {
						$inst->init();
					}
					$this->modules[ $class ] = $inst;
				}
			}
		}
	}

	public function get_module( string $class ) {
		return $this->modules[ $class ] ?? null;
	}

	public function get_ml_client() {
		return $this->get_module( 'Smart_IDS_ML_Client' );
	}

	public function get_llm_client() {
		return $this->get_module( 'Smart_IDS_LLM_Client' );
	}

	public function get_interceptor() {
		return $this->get_module( 'Smart_IDS_Interceptor' );
	}

	public function get_quarantine() {
		return $this->get_module( 'Smart_IDS_Quarantine' );
	}

	public function get_notifications() {
		return $this->get_module( 'Smart_IDS_Notifications' );
	}

	public static function activate(): void {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		$charset = $wpdb->get_charset_collate();
		$prefix  = $wpdb->prefix;

		$tables = array(
			"CREATE TABLE {$prefix}sids_logs (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				time datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
				event_type varchar(100) NOT NULL,
				severity int(11) NOT NULL DEFAULT 0,
				details longtext,
				ip_address varchar(45) DEFAULT '',
				PRIMARY KEY (id),
				KEY event_type (event_type),
				KEY time (time)
			) {$charset};",
			"CREATE TABLE {$prefix}sids_fim_hashes (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				file_path varchar(255) NOT NULL,
				expected_hash varchar(64) NOT NULL,
				last_checked datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY (id),
				UNIQUE KEY file_path (file_path)
			) {$charset};",
			"CREATE TABLE {$prefix}sids_ip_blocks (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				ip_address varchar(45) NOT NULL,
				failed_attempts int(11) unsigned NOT NULL DEFAULT 0,
				lockout_time datetime DEFAULT NULL,
				reason varchar(255) DEFAULT '',
				PRIMARY KEY (id),
				UNIQUE KEY ip_address (ip_address)
			) {$charset};",
			"CREATE TABLE {$prefix}sids_blocklist (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				file_path varchar(255) NOT NULL,
				file_hash varchar(64) DEFAULT '',
				status varchar(50) DEFAULT 'pending',
				rf_score decimal(5,4) DEFAULT 0.0000,
				ng_score decimal(5,4) DEFAULT 0.0000,
				decision varchar(50) DEFAULT '',
				ip_address varchar(45) DEFAULT '',
				created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY (id),
				KEY file_hash (file_hash),
				KEY status (status)
			) {$charset};",
			"CREATE TABLE {$prefix}sids_verdict_cache (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				file_hash varchar(64) NOT NULL,
				verdict varchar(50) DEFAULT '',
				score decimal(5,4) DEFAULT 0.0000,
				created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY (id),
				UNIQUE KEY file_hash (file_hash)
			) {$charset};",
			"CREATE TABLE {$prefix}sids_pending_scans (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				file_path varchar(255) NOT NULL,
				file_hash varchar(64) DEFAULT '',
				request_ip varchar(45) DEFAULT '',
				request_uri varchar(255) DEFAULT '',
				score int(11) DEFAULT 0,
				route varchar(50) DEFAULT '',
				rf_score decimal(5,4) DEFAULT 0.0000,
				ng_score decimal(5,4) DEFAULT 0.0000,
				status varchar(50) DEFAULT 'pending',
				created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY (id)
			) {$charset};",
			"CREATE TABLE {$prefix}sids_attack_log (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				time datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
				attack_type varchar(100) DEFAULT '',
				ip_address varchar(45) DEFAULT '',
				details longtext,
				PRIMARY KEY (id),
				KEY ip_address (ip_address)
			) {$charset};",
			"CREATE TABLE {$prefix}sids_notifications (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				type varchar(50) DEFAULT '',
				message longtext,
				is_read tinyint(1) DEFAULT 0,
				bl_id bigint(20) unsigned DEFAULT 0,
				action varchar(20) DEFAULT '',
				token char(64) DEFAULT '',
				expires_at datetime DEFAULT NULL,
				used_at datetime DEFAULT NULL,
				created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
				PRIMARY KEY (id),
				UNIQUE KEY token (token),
				KEY bl_id (bl_id)
			) {$charset};",
			"CREATE TABLE {$prefix}sids_deception_log (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				ts datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
				attacker_ip varchar(45) DEFAULT '',
				c2_url varchar(255) DEFAULT '',
				host varchar(255) DEFAULT '',
				resolved_ip varchar(45) DEFAULT '',
				source_file varchar(512) DEFAULT '',
				method varchar(50) DEFAULT '',
				PRIMARY KEY (id),
				KEY host (host)
			) {$charset};",
		);

		foreach ( $tables as $sql ) {
			dbDelta( $sql );
		}

		// FIM cron is bound at runtime by Smart_IDS_FIM::init() based on
		// smart_ids_fim_cron_mode (default 'system_cron'). The activator only
		// schedules the WP-Cron variant when explicitly requested; the default
		// path relies on an OS-level cron invoking bin/fim-scan.php.
		if ( 'wp_cron' === get_option( 'smart_ids_fim_cron_mode', 'system_cron' ) ) {
			if ( ! wp_next_scheduled( 'smart_ids_fim_cron_hook' ) ) {
				wp_schedule_event( time(), 'sids_every_minute', 'smart_ids_fim_cron_hook' );
			}
		}
		if ( ! wp_next_scheduled( 'smart_ids_active_defense_cron' ) ) {
			wp_schedule_event( time(), 'hourly', 'smart_ids_active_defense_cron' );
		}
		if ( ! wp_next_scheduled( 'smart_ids_cleanup_logs' ) ) {
			wp_schedule_event( time(), 'daily', 'smart_ids_cleanup_logs' );
		}

		update_option( 'smart_ids_activation_time', current_time( 'mysql' ) );
		add_option( 'smart_ids_disallow_file_edit', true );
		update_option( 'smart_ids_db_version', self::DB_VERSION, false );

		// Deploy Layer 2 trap files so they exist immediately after activation.
		require_once SMART_IDS_PLUGIN_DIR . 'includes/class-smart-ids-honeytoken.php';
		require_once SMART_IDS_PLUGIN_DIR . 'includes/class-smart-ids-canary.php';
		Smart_IDS_HoneyToken::deploy_trap_file();
		Smart_IDS_Canary::deploy();
	}

	public static function deactivate(): void {
		wp_clear_scheduled_hook( 'smart_ids_fim_cron_hook' );
		wp_clear_scheduled_hook( 'smart_ids_active_defense_cron' );
		wp_clear_scheduled_hook( 'smart_ids_cleanup_logs' );
		wp_clear_scheduled_hook( 'smart_ids_interceptor_sync_cron' );
		wp_clear_scheduled_hook( 'smart_ids_hourly_safety_resync' );

		require_once SMART_IDS_PLUGIN_DIR . 'includes/class-smart-ids-active-defense.php';
		Smart_IDS_Active_Defense::instance()->deactivate();

		require_once SMART_IDS_PLUGIN_DIR . 'includes/class-smart-ids-honeytoken.php';
		require_once SMART_IDS_PLUGIN_DIR . 'includes/class-smart-ids-canary.php';
		Smart_IDS_HoneyToken::remove_trap();
		Smart_IDS_Canary::remove();
	}

	public static function uninstall(): void {
		self::deactivate();
		global $wpdb;
		$tables = array( 'sids_logs', 'sids_fim_hashes', 'sids_ip_blocks', 'sids_blocklist', 'sids_verdict_cache', 'sids_pending_scans', 'sids_attack_log', 'sids_notifications', 'sids_deception_log' );
		foreach ( $tables as $t ) {
			$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}{$t}" ); // phpcs:ignore
		}

		// Remove ALL plugin options (not a hand-picked subset) — including the
		// encrypted LLM key (smart_ids_llm_api_key_enc) and ML key, which must
		// never survive an uninstall. Mirrors uninstall.php so the manual
		// Maintenance → Uninstall button leaves the same clean state as a
		// plugin deletion from the WordPress admin.
		$wpdb->query( $wpdb->prepare(
			"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s",
			$wpdb->esc_like( 'smart_ids_' ) . '%'
		) ); // phpcs:ignore

		// Purge plugin transients (values + timeouts) for both key prefixes.
		foreach ( array( 'sids_', 'smart_ids_' ) as $prefix ) {
			$esc = $wpdb->esc_like( $prefix );
			$wpdb->query( $wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
				'_transient_' . $esc . '%',
				'_transient_timeout_' . $esc . '%'
			) ); // phpcs:ignore
		}
	}

	public function get_all_tables(): array {
		global $wpdb;
		$tables = array();
		$names  = array( 'sids_logs', 'sids_fim_hashes', 'sids_ip_blocks', 'sids_blocklist', 'sids_verdict_cache', 'sids_pending_scans', 'sids_attack_log', 'sids_notifications', 'sids_deception_log' );
		foreach ( $names as $name ) {
			$tables[] = $wpdb->prefix . $name;
		}
		return $tables;
	}
}
