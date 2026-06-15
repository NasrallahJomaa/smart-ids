<?php
/**
 * Smart-IDS Active Defense
 *
 * Outbound HTTP firewall (Layer A via pre_http_request + Layer B via OS iptables),
 * Magika upload guard, scheduled file scanning.
 *
 * @package Smart_IDS
 * @since 1.0.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Smart_IDS_Active_Defense {

	private static $instance = null;
	private $c2_blocklist = array( 'rakuten9qjp.click' );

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
		add_filter( 'pre_http_request', array( $this, 'block_c2_requests' ), 10, 3 );
		add_filter( 'wp_handle_upload_prefilter', array( $this, 'intercept_and_scan_upload' ), 1 );
		add_action( 'smart_ids_active_defense_cron', array( $this, 'scan_recent_files' ) );
		if ( $this->is_iptables_enabled() ) {
			$this->sync_iptables_rules();
		}
	}

	public function deactivate(): void {
		$this->clear_iptables_rules();
	}

	public function is_iptables_enabled(): bool {
		return (bool) get_option( 'smart_ids_iptables_enabled', false );
	}

	public function add_c2_domain( string $domain ): void {
		$domain = strtolower( trim( $domain ) );
		if ( ! in_array( $domain, $this->c2_blocklist, true ) ) {
			$this->c2_blocklist[] = $domain;
			if ( $this->is_iptables_enabled() ) {
				$this->sync_iptables_rules();
			}
		}
	}

	/**
	 * Reconcile the kernel iptables chain with the admin-managed C2 IP list.
	 *
	 * v1.1.2 refactor:
	 *   - desired = the admin-curated option (smart_ids_iptables_c2_ips) ∪ any
	 *     IPs resolved from the hardcoded c2_blocklist seed domains
	 *   - current = the IPs actually installed in OUTPUT (parsed from iptables -L)
	 * The option is left as-is unless we need to add seed-domain IPs to it,
	 * which makes the admin UI a faithful display of what's enforced.
	 *
	 * Previously, this function used the seed list as $desired and the option
	 * as $current, then overwrote the option with the merge — which silently
	 * wiped any IP the admin had added via the C2 Surveillance UI.
	 */
	public function sync_iptables_rules(): void {
		if ( ! function_exists( 'shell_exec' ) || 'Linux' !== PHP_OS_FAMILY ) {
			return;
		}
		$option_ips = (array) get_option( 'smart_ids_iptables_c2_ips', array() );
		$seed_ips   = $this->resolve_c2_ips();
		$desired    = array_values( array_unique( array_merge( $option_ips, $seed_ips ) ) );
		$current    = $this->list_kernel_drop_rules();

		foreach ( array_diff( $desired, $current ) as $ip ) {
			$this->iptables_add( $ip );
		}
		foreach ( array_diff( $current, $desired ) as $ip ) {
			$this->iptables_remove( $ip );
		}
		// Persist the union so the option matches what's enforced; only mutate
		// if seed IPs actually contributed something new.
		if ( $desired !== $option_ips ) {
			update_option( 'smart_ids_iptables_c2_ips', $desired, false );
		}
	}

	/**
	 * Parse `iptables -L OUTPUT -n` to learn which IPs are currently DROP'd.
	 * Returns a list of destination IPs (string).
	 */
	private function list_kernel_drop_rules(): array {
		$out = (string) @shell_exec( 'sudo -n iptables -L OUTPUT -n 2>/dev/null' );
		if ( '' === $out ) {
			return array();
		}
		$ips = array();
		foreach ( preg_split( "/\r?\n/", $out ) as $line ) {
			// Format: "DROP   0    --  0.0.0.0/0   104.20.23.154"
			if ( preg_match( '/^DROP\s+\S+\s+--\s+\S+\s+(\S+)/', $line, $m ) ) {
				$dst = $m[1];
				// Strip CIDR /32
				$dst = preg_replace( '#/32$#', '', $dst );
				if ( filter_var( $dst, FILTER_VALIDATE_IP ) ) {
					$ips[] = $dst;
				}
			}
		}
		return $ips;
	}

	public function clear_iptables_rules(): void {
		if ( ! function_exists( 'shell_exec' ) || 'Linux' !== PHP_OS_FAMILY ) {
			return;
		}
		foreach ( (array) get_option( 'smart_ids_iptables_c2_ips', array() ) as $ip ) {
			$this->iptables_remove( $ip );
		}
		delete_option( 'smart_ids_iptables_c2_ips' );
	}

	private function resolve_c2_ips(): array {
		$ips = array();
		foreach ( $this->c2_blocklist as $domain ) {
			$ip = gethostbyname( $domain );
			if ( $ip && $ip !== $domain && filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
				$ips[] = $ip;
			}
		}
		return array_values( array_unique( $ips ) );
	}

	private function iptables_add( string $ip ): bool {
		// www-data needs `sudo -n iptables` (sudoers.d/smart-ids grants it).
		// Plain `iptables` would be permission-denied silently due to the @ + 2>/dev/null.
		$esc = escapeshellarg( $ip );
		$check = (string) @shell_exec( "sudo -n iptables -C OUTPUT -d {$esc} -j DROP 2>/dev/null; echo $?" );
		if ( '0' === trim( $check ) ) {
			return true;
		}
		@shell_exec( "sudo -n iptables -I OUTPUT -d {$esc} -j DROP 2>/dev/null" );
		$verify = (string) @shell_exec( "sudo -n iptables -C OUTPUT -d {$esc} -j DROP 2>/dev/null; echo $?" );
		return '0' === trim( $verify );
	}

	private function iptables_remove( string $ip ): void {
		$esc = escapeshellarg( $ip );
		@shell_exec( "sudo -n iptables -D OUTPUT -d {$esc} -j DROP 2>/dev/null" );
	}

	/**
	 * Static hosts to skip when logging outbound observations. These are
	 * intra-stack calls (wp-cron self-pings, container DNS) that aren't C2
	 * relevant. The plugin's own ML host is added dynamically below.
	 */
	private const EGRESS_SKIP_HOSTS_STATIC = array(
		'localhost', '127.0.0.1', '::1',
	);

	private function egress_skip_hosts(): array {
		$skip = self::EGRESS_SKIP_HOSTS_STATIC;
		$ml_url = (string) get_option( 'smart_ids_ml_api_url', '' );
		if ( '' !== $ml_url ) {
			$ml_host = strtolower( (string) parse_url( $ml_url, PHP_URL_HOST ) );
			if ( '' !== $ml_host ) {
				$skip[] = $ml_host;
			}
		}
		// REST callback host (typically 127.0.0.1; already in static list, but cheap to include).
		$skip[] = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		return array_values( array_unique( array_filter( $skip ) ) );
	}

	public function block_c2_requests( $preempt, $parsed_args, $url ) {
		$host = strtolower( (string) parse_url( $url, PHP_URL_HOST ) );
		if ( '' === $host ) {
			return $preempt;
		}

		// Layer 2A enforcement: blocklist check first. If matched, log + block.
		foreach ( $this->c2_blocklist as $blocked ) {
			if ( $host === $blocked || substr( $host, -strlen( '.' . $blocked ) ) === '.' . $blocked ) {
				global $wpdb;
				$wpdb->insert( $wpdb->prefix . 'sids_logs', array( 'time' => current_time( 'mysql' ), 'event_type' => 'C2_COMMUNICATION_BLOCKED', 'severity' => 9, 'details' => wp_json_encode( array( 'url' => $url ) ), 'ip_address' => Smart_IDS_Utils::get_client_ip() ) ); // phpcs:ignore
				$this->log_outbound_observation( $host, $url, 'blocked', $blocked );
				return new WP_Error( 'http_request_blocked', __( 'Request blocked by Smart-IDS Outbound Firewall.', 'smart-ids' ) );
			}
		}

		// Skip noise from intra-stack traffic (wp-cron loopback, our own ML
		// service, the WP host itself for REST callbacks, etc.).
		if ( in_array( $host, $this->egress_skip_hosts(), true ) ) {
			return $preempt;
		}

		// Spec: C2 OBSERVES outbound flow. Every wp_remote_* call gets logged
		// to sids_deception_log so the admin's C2 Surveillance view shows the
		// full picture (legitimate WP updates + suspicious traffic alike).
		// The admin then decides which hosts to enforce against.
		$this->log_outbound_observation( $host, $url, 'outbound', '' );
		return $preempt;
	}

	/**
	 * Cheap rate-limited write to sids_deception_log. 10-second dedupe so
	 * bursts (e.g. plugin update check hitting 30 manifests in 2s) coalesce
	 * to ~1 row, but extended activity (multi-minute updates) still produces
	 * a meaningful hit count in the Surveillance aggregated view.
	 */
	private function log_outbound_observation( string $host, string $url, string $method, string $matched_rule ): void {
		$key = 'sids_egress_seen_' . md5( $host . '|' . $method );
		if ( get_transient( $key ) ) {
			return;
		}
		set_transient( $key, 1, 10 );

		// Best-effort IP resolution — won't block on DNS failure.
		$ip = '';
		$resolved = @gethostbyname( $host );
		if ( $resolved && $resolved !== $host && filter_var( $resolved, FILTER_VALIDATE_IP ) ) {
			$ip = $resolved;
		}

		// Identify what triggered this outbound call. parse from backtrace
		// just deeply enough to find the first non-WP-core file. Caps depth
		// at 12 frames so it doesn't blow up CPU.
		$source = $this->guess_outbound_source();

		global $wpdb;
		$wpdb->insert( $wpdb->prefix . 'sids_deception_log', array(
			'ts'          => current_time( 'mysql' ),
			'attacker_ip' => $this->get_server_ip(),
			'c2_url'      => $url,
			'host'        => $host,
			'resolved_ip' => $ip,
			'source_file' => $source,
			'method'      => $method,
		), array( '%s', '%s', '%s', '%s', '%s', '%s', '%s' ) ); // phpcs:ignore
	}

	/**
	 * Resolve the IP this WordPress server is running on. Used as the source
	 * value for outbound rows in sids_deception_log so the "Source IP" column
	 * shows a real IP — not a placeholder. Falls back through:
	 *   1. $_SERVER['SERVER_ADDR']         — Apache-bound IP, set in HTTP ctx.
	 *   2. gethostbyname( gethostname() )  — works at CLI (cron tasks).
	 *   3. 127.0.0.1                       — last resort.
	 */
	private function get_server_ip(): string {
		$addr = (string) ( $_SERVER['SERVER_ADDR'] ?? '' );
		if ( '' !== $addr && filter_var( $addr, FILTER_VALIDATE_IP ) ) {
			return $addr;
		}
		$host = (string) @gethostname();
		if ( '' !== $host ) {
			$resolved = @gethostbyname( $host );
			if ( $resolved && $resolved !== $host && filter_var( $resolved, FILTER_VALIDATE_IP ) ) {
				return $resolved;
			}
		}
		return '127.0.0.1';
	}

	/**
	 * Walk the PHP call stack and identify the file that triggered the
	 * outbound HTTP call. We deliberately collapse the entire WordPress
	 * core call chain into the single placeholder `(wp-core)` because the
	 * core files (wp-http.php / update.php / class-wp-textdomain-registry.php
	 * etc.) are noise for the admin — every WP outbound call would otherwise
	 * be labeled "wp-http.php did it". The interesting answer is "which
	 * plugin / theme caused this?". When no third party is in the chain at
	 * all, the call genuinely came from WordPress itself and `(wp-core)`
	 * is the right label.
	 */
	private function guess_outbound_source(): string {
		$frames = debug_backtrace( DEBUG_BACKTRACE_IGNORE_ARGS, 24 );
		foreach ( $frames as $f ) {
			if ( empty( $f['file'] ) ) {
				continue;
			}
			$file = (string) $f['file'];
			$line = isset( $f['line'] ) ? (int) $f['line'] : 0;

			// Skip WP core (wp-includes, wp-admin) and our own plugin frames.
			if ( false !== strpos( $file, '/wp-includes/' ) ) { continue; }
			if ( false !== strpos( $file, '/wp-admin/' ) ) { continue; }
			if ( false !== strpos( $file, '/plugins/smart-ids/' ) ) { continue; }

			return $line ? $file . ':' . $line : $file;
		}
		return '(wp-core)';
	}

	public function intercept_and_scan_upload( $file ) {
		if ( empty( $file['tmp_name'] ) || ! is_readable( $file['tmp_name'] ) ) {
			return $file;
		}
		$tmp      = $file['tmp_name'];
		$name     = (string) ( $file['name'] ?? '' );
		$ext      = strtolower( pathinfo( $name, PATHINFO_EXTENSION ) );
		$reject = function ( $event, $reason ) use ( &$file, $name ) {
			$file['error'] = __( 'Smart-IDS: ', 'smart-ids' ) . $reason;
			$ip = Smart_IDS_Utils::get_client_ip();
			global $wpdb;
			// 1. Audit log (Threats tab + activity feed)
			$wpdb->insert( $wpdb->prefix . 'sids_logs', array(
				'time'       => current_time( 'mysql' ),
				'event_type' => $event,
				'severity'   => 8,
				'details'    => wp_json_encode( array( 'file' => $name, 'reason' => $reason ) ),
				'ip_address' => $ip,
			) ); // phpcs:ignore
			// 2. Attack log so the Dashboard "Attacks Blocked (24h)" counter
			//    includes upload-guard rejections (same pattern as ML/WAF/BF).
			$wpdb->insert( $wpdb->prefix . 'sids_attack_log', array(
				'time'        => current_time( 'mysql' ),
				'attack_type' => $event,
				'ip_address'  => $ip,
				'details'     => wp_json_encode( array( 'file' => $name, 'reason' => $reason ) ),
			), array( '%s', '%s', '%s', '%s' ) ); // phpcs:ignore
			// 3. Email — gated by the 'upload_blocked' opt-in event.
			//    Per-(event, filename) throttle ensures a single drive-by
			//    upload-spamming attacker can't flood the inbox.
			$notif = Smart_IDS::instance()->get_notifications();
			if ( $notif && $notif->should_send( 'upload_blocked', $name ) ) {
				$subject = sprintf( __( 'Malicious upload blocked: %s', 'smart-ids' ), $event );
				$body = sprintf(
					__( "Smart-IDS rejected an upload at the Media Library / Customizer:\n\nFile name: %s\nReason:    %s\nDetector:  %s\nAttacker:  %s\n\nNo file was written to disk. Review in Layer 2 → Upload Guard.", 'smart-ids' ),
					$name, $reason, $event, $ip ?: '(unknown)'
				);
				$notif->email_admin( $subject, $body );
			}
			return $file;
		};

		// 1. Magic-byte sanity: reject PHP shebang regardless of declared extension.
		$magic = (string) @file_get_contents( $tmp, false, null, 0, 16 );
		if ( '' !== $magic && '3c3f7068' === substr( bin2hex( $magic ), 0, 8 ) ) {
			return $reject( 'MAGIC_BYTE_SPOOFING', __( 'Magic byte spoofing detected — upload rejected.', 'smart-ids' ) );
		}
		if ( in_array( $ext, array( 'php', 'phtml', 'phar', 'phps', 'php5', 'php7', 'pht' ), true ) ) {
			return $reject( 'PHP_UPLOAD_BLOCKED', __( 'PHP-extension uploads are never permitted.', 'smart-ids' ) );
		}

		// 2. Magika integration (when CLI is available — set smart_ids_magika_bin).
		// Magika v2 changed the JSON schema from {output: {label}} to
		// {result: {value: {output: {label}}}}. We probe both so the plugin
		// works against both CLI versions transparently.
		$magika_bin = (string) get_option( 'smart_ids_magika_bin', '' );
		if ( '' !== $magika_bin && function_exists( 'shell_exec' ) && is_executable( $magika_bin ) ) {
			$out  = (string) @shell_exec( escapeshellcmd( $magika_bin ) . ' --json ' . escapeshellarg( $tmp ) . ' 2>/dev/null' );
			$data = json_decode( $out, true );
			$label = '';
			if ( is_array( $data ) && isset( $data[0] ) ) {
				$row = $data[0];
				// v2 schema
				if ( isset( $row['result']['value']['output']['label'] ) ) {
					$label = (string) $row['result']['value']['output']['label'];
				} elseif ( isset( $row['result']['value']['dl']['label'] ) ) {
					$label = (string) $row['result']['value']['dl']['label'];
				}
				// v1 schema (legacy)
				elseif ( isset( $row['output']['ct_label'] ) ) {
					$label = (string) $row['output']['ct_label'];
				} elseif ( isset( $row['output']['label'] ) ) {
					$label = (string) $row['output']['label'];
				}
			}
			// Executable / interpretable content types. 'shell' is what
			// Magika v2 returns for bash scripts — the v1 label was 'sh'.
			$blocked_labels = array(
				'php', 'phps', 'phpx',
				'script', 'shell',
				'sh', 'bash', 'pl', 'perl', 'py', 'python', 'rb', 'ruby',
				'javascript', 'jscript',
				'executable', 'elf', 'pe', 'macho',
				'batch', 'powershell', 'ps1',
			);
			if ( '' !== $label && in_array( strtolower( $label ), $blocked_labels, true ) ) {
				return $reject( 'MAGIKA_DETECTED_EXECUTABLE', sprintf( __( 'Upload identified as %s by Magika.', 'smart-ids' ), $label ) );
			}
		} else {
			// 3. Fallback: WP MIME allowlist (file_type_or_ext check using extension + magic).
			$wp_check = wp_check_filetype_and_ext( $tmp, $name );
			$allowed  = get_allowed_mime_types();
			$detected = (string) ( $wp_check['type'] ?? '' );
			if ( '' === $detected || ! in_array( $detected, $allowed, true ) ) {
				return $reject( 'MIME_NOT_ALLOWED', __( 'File type not in allow-list (Magika unavailable, conservative fallback).', 'smart-ids' ) );
			}
		}

		return $file;
	}

	public function scan_recent_files(): void {
		$directories = array( WP_CONTENT_DIR . '/uploads', WP_CONTENT_DIR . '/plugins' );
		$cutoff      = time() - 3600;
		global $wpdb;
		$log_table  = $wpdb->prefix . 'sids_logs';
		$instrument = class_exists( 'Smart_IDS_Scan_Status' );
		$findings   = array( 'recent_files' => 0, 'analyzed' => 0, 'quarantined' => 0 );
		if ( $instrument ) {
			Smart_IDS_Scan_Status::start( 'active_defense', 0, __( 'Scanning recent uploads/plugins', 'smart-ids' ) );
		}
		foreach ( $directories as $dir ) {
			if ( ! is_dir( $dir ) ) {
				continue;
			}
			if ( $instrument ) {
				Smart_IDS_Scan_Status::step( 'active_defense', sprintf( __( 'Walking %s', 'smart-ids' ), basename( rtrim( $dir, '/' ) ) ), $findings['recent_files'], 0, $dir );
			}
			$iterator = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $dir, RecursiveDirectoryIterator::SKIP_DOTS ) );
			foreach ( $iterator as $file ) {
				if ( ! $file->isFile() || $file->getExtension() !== 'php' ) {
					continue;
				}
				if ( $file->getMTime() < $cutoff ) {
					continue;
				}
				$path = $file->getPathname();
				$findings['recent_files']++;
				if ( $instrument ) {
					Smart_IDS_Scan_Status::step( 'active_defense', __( 'Analyzing recent files', 'smart-ids' ), $findings['recent_files'], 0, $path );
				}
				$hash = hash_file( 'sha256', $path );
				$already = $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$wpdb->prefix}sids_blocklist WHERE file_hash = %s AND status != 'released'", $hash ) ); // phpcs:ignore
				if ( $already ) {
					continue;
				}
				$ml = Smart_IDS::instance()->get_ml_client();
				if ( ! $ml ) {
					continue;
				}
				$content = file_get_contents( $path );
				$result  = $ml->analyze( $path, $content );
				if ( isset( $result['error'] ) ) {
					if ( $instrument ) { Smart_IDS_Scan_Status::error( 'active_defense', $result['error'] ); }
					continue;
				}
				$findings['analyzed']++;
				$rf  = isset( $result['rf_score'] ) ? (float) $result['rf_score'] : 0.0;
				$ng  = isset( $result['ng_score'] ) ? (float) $result['ng_score'] : 0.0;
				$mean = ( $rf + $ng ) / 2.0;
				if ( $mean >= 0.60 ) {
					$wpdb->insert( $wpdb->prefix . 'sids_blocklist', array( 'file_path' => $path, 'file_hash' => $hash, 'status' => 'pending_quarantine', 'rf_score' => $rf, 'ng_score' => $ng, 'decision' => 'scheduled_scan', 'ip_address' => '' ), array( '%s', '%s', '%s', '%f', '%f', '%s', '%s' ) ); // phpcs:ignore
					Smart_IDS_Quarantine::quarantine_file( $path, $hash );
					$wpdb->insert( $log_table, array( 'time' => current_time( 'mysql' ), 'event_type' => 'SCHEDULED_SCAN_QUARANTINE', 'severity' => 6, 'details' => wp_json_encode( array( 'file' => $path, 'rf' => $rf, 'ng' => $ng ) ), 'ip_address' => '' ) ); // phpcs:ignore
					$findings['quarantined']++;
				}
			}
		}
		if ( $instrument ) {
			Smart_IDS_Scan_Status::complete( 'active_defense', $findings );
		}
	}

	public static function schedule_cron(): void {
		if ( ! wp_next_scheduled( 'smart_ids_active_defense_cron' ) ) {
			wp_schedule_event( time(), 'hourly', 'smart_ids_active_defense_cron' );
		}
	}

	public static function clear_cron(): void {
		wp_clear_scheduled_hook( 'smart_ids_active_defense_cron' );
	}
}
