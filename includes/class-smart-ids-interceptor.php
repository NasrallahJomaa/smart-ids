<?php
/**
 * Smart-IDS Layer 0 Lifecycle Manager
 *
 * Deploy/undeploy prepend, config generation, flat-file DB sync,
 * pending HOLD record processing with LLM benign release.
 *
 * @package Smart_IDS
 * @since 1.0.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Smart_IDS_Interceptor {

	private static $instance = null;
	const CRON_HOOK         = 'smart_ids_interceptor_sync_cron';
	const RESYNC_HOOK       = 'smart_ids_hourly_safety_resync';

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	public function init(): void {
		add_filter( 'cron_schedules', array( $this, 'add_minute_schedule' ) );
		add_action( self::CRON_HOOK, array( $this, 'process_pending_scans' ) );
		add_action( self::RESYNC_HOOK, array( $this, 'safety_resync' ) );
		if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_event( time(), 'sids_every_minute', self::CRON_HOOK );
		}
		// Safety re-sync runs every minute. Cheap (one SQL query + one atomic
		// file write) and self-heals any flat-file drift within 60s, including
		// the situation where blocklist.json got polluted with manual_scan /
		// protected_alert rows by an old code path and nothing else has
		// triggered a sync since.
		if ( ! wp_next_scheduled( self::RESYNC_HOOK ) ) {
			wp_schedule_event( time() + 60, 'sids_every_minute', self::RESYNC_HOOK );
		}
	}

	public function safety_resync(): void {
		$this->sync_blocklist_json();
		$this->sync_verdict_cache_json();
		$this->sync_fim_paths_json();
	}

	public function add_minute_schedule( $schedules ) {
		if ( ! isset( $schedules['sids_every_minute'] ) ) {
			$schedules['sids_every_minute'] = array( 'interval' => 60, 'display' => __( 'Every Minute', 'smart-ids' ) );
		}
		return $schedules;
	}

	public function deploy(): bool {
		$data_dir = WP_CONTENT_DIR . '/smart-ids-data';
		if ( ! is_dir( $data_dir ) ) {
			wp_mkdir_p( $data_dir );
		}
		$this->write_data_dir_web_block( $data_dir );
		$src  = SMART_IDS_PLUGIN_DIR . 'smart-ids-prepend.php';
		$dest = $data_dir . '/smart-ids-prepend.php';
		// Pre-unlink so we don't trip over ownership/permission of a previously
		// root-written file. Directory write permission is enough to unlink+create.
		if ( file_exists( $dest ) ) {
			@unlink( $dest );
		}
		if ( ! copy( $src, $dest ) ) {
			return false;
		}

		$this->write_config();

		$htaccess = ABSPATH . '.htaccess';
		if ( file_exists( $htaccess ) && is_writable( $htaccess ) ) {
			$content = file_get_contents( $htaccess );
			if ( false === strpos( $content, 'auto_prepend_file' ) ) {
				$directive = "\n# Smart-IDS Layer 0 Interceptor\nphp_value auto_prepend_file " . $dest . "\n";
				file_put_contents( $htaccess, $directive, FILE_APPEND | LOCK_EX );
			}
		}

		$user_ini = ABSPATH . '.user.ini';
		if ( ! file_exists( $user_ini ) || is_writable( $user_ini ) ) {
			$directive = "auto_prepend_file = " . $dest . "\n";
			file_put_contents( $user_ini, $directive, LOCK_EX );
		}

		$this->sync_blocklist_json();
		$this->sync_verdict_cache_json();
		$this->sync_fim_paths_json();
		return true;
	}

	public function undeploy(): void {
		$files = array(
			WP_CONTENT_DIR . '/smart-ids-data/smart-ids-prepend.php',
			WP_CONTENT_DIR . '/smart-ids-data/smart-ids-config.php',
		);
		foreach ( $files as $f ) {
			if ( file_exists( $f ) ) {
				@unlink( $f );
			}
		}

		$htaccess = ABSPATH . '.htaccess';
		if ( file_exists( $htaccess ) && is_writable( $htaccess ) ) {
			$content = file_get_contents( $htaccess );
			if ( false !== strpos( $content, 'Smart-IDS Layer 0 Interceptor' ) ) {
				$content = preg_replace( '/\n# Smart-IDS Layer 0 Interceptor\nphp_value auto_prepend_file .*\n/', '', $content );
				file_put_contents( $htaccess, $content, LOCK_EX );
			}
		}

		$user_ini = ABSPATH . '.user.ini';
		if ( file_exists( $user_ini ) && is_writable( $user_ini ) ) {
			$content = file_get_contents( $user_ini );
			if ( false !== strpos( $content, 'auto_prepend_file' ) ) {
				$content = preg_replace( '/auto_prepend_file = .*\n/', '', $content );
				file_put_contents( $user_ini, $content, LOCK_EX );
			}
		}
	}

	private function write_config(): void {
		global $wpdb, $wp_rewrite;
		// The prepend runs INSIDE Apache (same container), so it must reach the
		// REST API via an internally-reachable host — not the public-facing
		// site URL. On WP behind a reverse proxy / on a non-80 host port
		// (e.g. docker maps 8080 → 80), get_rest_url() returns the EXTERNAL
		// URL, which the prepend can't reach from inside the container.
		// We strip the host portion and force 127.0.0.1, then rebuild the path.
		// get_rest_url() calls $wp_rewrite->using_index_permalinks(); if it's
		// invoked before $wp_rewrite is built (very early in the request) that
		// fatals. We only need the PATH portion here anyway, so fall back to the
		// standard REST path when $wp_rewrite isn't ready yet.
		$public_rest_base   = ( $wp_rewrite instanceof WP_Rewrite )
			? trailingslashit( get_rest_url( null, 'smart-ids/v1' ) )
			: home_url( '/wp-json/smart-ids/v1/' );
		$internal_host      = apply_filters( 'smart_ids_internal_rest_host', '127.0.0.1' );
		$parsed             = wp_parse_url( $public_rest_base );
		$path               = isset( $parsed['path'] ) ? $parsed['path'] : '/wp-json/smart-ids/v1/';
		$internal_rest_base = 'http://' . $internal_host . $path;
		$config = array(
			'db_host'         => DB_HOST,
			'db_name'         => DB_NAME,
			'db_user'         => DB_USER,
			'db_pass'         => DB_PASSWORD,
			'db_prefix'       => $wpdb->prefix,
			'db_charset'      => DB_CHARSET,
			'ml_url'          => get_option( 'smart_ids_ml_api_url', 'http://smart-ids-ml-engine:5000/analyze' ),
			'ml_key'          => get_option( 'smart_ids_ml_api_key', '' ),
			'async_scan_url'  => $internal_rest_base . 'async-scan',
			'log_url'         => $internal_rest_base . 'log',
			'deception_url'   => $internal_rest_base . 'deception-event',
			'hold_result_url' => $internal_rest_base . 'hold-result',
			'threshold'       => array( 'low' => 30, 'hold' => 50 ),
			'plugin_dir'      => SMART_IDS_PLUGIN_DIR,
			'data_dir'        => WP_CONTENT_DIR . '/smart-ids-data',
			'abspath'         => ABSPATH,
		);
		$php = "<?php\n// Smart-IDS Layer 0 Config — auto-generated\nreturn " . var_export( $config, true ) . ";\n";
		$path = WP_CONTENT_DIR . '/smart-ids-data/smart-ids-config.php';
		if ( file_exists( $path ) ) {
			@unlink( $path );
		}
		file_put_contents( $path, $php, LOCK_EX );
	}

	public function process_pending_scans(): void {
		global $wpdb;
		$table = $wpdb->prefix . 'sids_pending_scans';
		$row   = $wpdb->get_row( "SELECT * FROM {$table} WHERE status = 'pending' ORDER BY created_at ASC LIMIT 1" ); // phpcs:ignore
		if ( ! $row ) {
			return;
		}
		$this->process_one_pending( $row );
	}

	private function process_one_pending( $row ): void {
		global $wpdb;
		$table = $wpdb->prefix . 'sids_pending_scans';
		$path  = $row->file_path;
		$hash  = $row->file_hash;
		$ip    = $row->request_ip;

		$wpdb->update( $table, array( 'status' => 'processing' ), array( 'id' => $row->id ) ); // phpcs:ignore

		$ml = Smart_IDS::instance()->get_ml_client();
		if ( ! $ml ) {
			$wpdb->update( $table, array( 'status' => 'ml_error' ), array( 'id' => $row->id ) ); // phpcs:ignore
			return;
		}

		$content = file_exists( $path ) ? file_get_contents( $path ) : '';
		$result  = $ml->analyze( $path, $content );
		if ( isset( $result['error'] ) ) {
			$wpdb->update( $table, array( 'status' => 'ml_error' ), array( 'id' => $row->id ) ); // phpcs:ignore
			return;
		}

		$out = Smart_IDS_Decision::apply( $result, $path, $hash, $ip, 'layer0' );

		$pending_status = $out['final_action'] ?? 'released';
		switch ( $pending_status ) {
			case 'block':
				$pending_status = 'blocked';
				break;
			case 'quarantine':
				$pending_status = 'quarantined';
				break;
			case 'release':
				$pending_status = 'llm_benign';
				break;
			case 'pass':
				$pending_status = 'released';
				break;
		}
		$wpdb->update( $table, array(
			'status'   => $pending_status,
			'rf_score' => $out['rf'] ?? 0.0,
			'ng_score' => $out['ng'] ?? 0.0,
			'route'    => $out['route'] ?? '',
		), array( 'id' => $row->id ) ); // phpcs:ignore
	}

	public function sync_blocklist_json(): void {
		global $wpdb;
		// Only ACTUAL block / quarantine statuses get pushed to the flat-file
		// blocklist that Layer 0's prepend uses for its 404 short-circuit.
		// Excluded:
		//   - 'released'          → admin already allowed it
		//   - 'manual_scan'       → 🔬 Inspect / Targeted-Scan forensic records
		//                            (the file is NOT to be blocked; the row is
		//                             a per-file analysis breadcrumb only)
		//   - 'protected_alert'   → wp-config / wp-load / etc. — never blocked
		//   - 'llm_confirmed_benign' → LLM cleared it
		$rows = $wpdb->get_results(
			"SELECT file_hash, file_path, status, ip_address
			   FROM {$wpdb->prefix}sids_blocklist
			  WHERE status NOT IN ('released', 'manual_scan', 'protected_alert', 'llm_confirmed_benign')"
		); // phpcs:ignore
		$data = array();
		foreach ( $rows as $r ) {
			$data[ $r->file_path ] = array( 'hash' => $r->file_hash, 'status' => $r->status, 'ip' => $r->ip_address );
		}
		$this->atomic_json_write( WP_CONTENT_DIR . '/smart-ids-data/blocklist.json', $data );
	}

	public function sync_verdict_cache_json(): void {
		global $wpdb;
		$rows = $wpdb->get_results( "SELECT file_hash, verdict, score FROM {$wpdb->prefix}sids_verdict_cache" ); // phpcs:ignore
		$data = array();
		foreach ( $rows as $r ) {
			$data[ $r->file_hash ] = array( 'verdict' => $r->verdict, 'score' => (float) $r->score );
		}
		$this->atomic_json_write( WP_CONTENT_DIR . '/smart-ids-data/verdict_cache.json', $data );
	}

	public function sync_fim_paths_json(): void {
		global $wpdb;
		// Only emit PHP-executable paths. The prepend's "unknown file" rule (+50)
		// fires when an incoming PHP request hits a path not in baseline; non-PHP
		// paths (.js, .css, etc.) never reach this code path, so including them
		// would bloat the JSON read on every request.
		$rows = $wpdb->get_results(
			"SELECT file_path FROM {$wpdb->prefix}sids_fim_hashes
			 WHERE LOWER(SUBSTRING_INDEX(file_path, '.', -1))
			   IN ('php','phtml','phar','pht','phps','php3','php4','php5','php7','php8')"
		); // phpcs:ignore
		$data = array();
		foreach ( $rows as $r ) {
			$data[ $r->file_path ] = 1;
		}
		$this->atomic_json_write( WP_CONTENT_DIR . '/smart-ids-data/fim_paths.json', $data );
	}

	private function write_data_dir_web_block( string $data_dir ): void {
		$htaccess = $data_dir . '/.htaccess';
		if ( ! file_exists( $htaccess ) ) {
			file_put_contents( $htaccess, "Order allow,deny\nDeny from all\n<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n", LOCK_EX );
		}
		$index = $data_dir . '/index.html';
		if ( ! file_exists( $index ) ) {
			file_put_contents( $index, '', LOCK_EX );
		}
	}

	private function atomic_json_write( string $path, array $data ): void {
		$dir = dirname( $path );
		if ( ! is_dir( $dir ) ) {
			wp_mkdir_p( $dir );
		}
		$tmp = $path . '.tmp.' . wp_rand();
		file_put_contents( $tmp, wp_json_encode( $data ), LOCK_EX );
		// Pre-unlink dest so rename() works even if dest is owned by a different
		// user (root-owned from a CLI-context deploy, www-data-owned from a
		// UI-context deploy). Dir write perm covers both unlink + rename.
		if ( file_exists( $path ) ) {
			@unlink( $path );
		}
		rename( $tmp, $path );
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
