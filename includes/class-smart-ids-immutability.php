<?php
/**
 * Smart-IDS Immutability Monitor
 *
 * @package Smart_IDS
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Smart_IDS_Immutability {

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	public function init(): void {
		add_action( 'smart_ids_active_defense_cron', array( $this, 'scan_for_locks' ) );
	}

	public function scan_for_locks(): void {
		if ( ! function_exists( 'shell_exec' ) ) {
			return;
		}

		$critical_files = array(
			ABSPATH . '.htaccess',
			ABSPATH . 'index.php',
			ABSPATH . 'wp-config.php',
			WP_CONTENT_DIR . '/smart-ids-data/smart-ids-prepend.php',
		);
		$total      = count( $critical_files );
		$instrument = class_exists( 'Smart_IDS_Scan_Status' );
		if ( $instrument ) {
			Smart_IDS_Scan_Status::start( 'immutability', $total, __( 'Checking critical files for OS locks', 'smart-ids' ) );
		}
		$checked    = 0;
		$locks_found = 0;
		$remediated  = 0;

		foreach ( $critical_files as $file ) {
			$checked++;
			if ( $instrument ) {
				Smart_IDS_Scan_Status::step( 'immutability', __( 'lsattr / ls -lO / attrib', 'smart-ids' ), $checked, $total, $file );
			}
			if ( ! file_exists( $file ) ) {
				continue;
			}
			$detection = $this->detect_lock( $file );
			if ( $detection['locked'] ) {
				$locks_found++;
				if ( $this->handle_locked_file( $file, $detection ) ) {
					$remediated++;
				}
			}
		}
		if ( $instrument ) {
			Smart_IDS_Scan_Status::complete( 'immutability', array(
				'files_checked' => $total,
				'locks_found'   => $locks_found,
				'remediated'    => $remediated,
			) );
		}
	}

	private function detect_lock( string $file ): array {
		$esc = escapeshellarg( $file );
		switch ( PHP_OS_FAMILY ) {
			case 'Linux':
				$attr = (string) @shell_exec( "lsattr {$esc} 2>/dev/null" );
				if ( preg_match( '/^[a-zA-Z-]*i[a-zA-Z-]*\s+/', $attr ) ) {
					return array( 'locked' => true, 'os' => 'linux', 'flag' => 'chattr+i' );
				}
				return array( 'locked' => false, 'os' => 'linux', 'flag' => '' );

			case 'Darwin':
				$attr = (string) @shell_exec( "ls -lO {$esc} 2>/dev/null" );
				if ( false !== stripos( $attr, 'uchg' ) || false !== stripos( $attr, 'schg' ) ) {
					$flag = false !== stripos( $attr, 'schg' ) ? 'schg' : 'uchg';
					return array( 'locked' => true, 'os' => 'darwin', 'flag' => $flag );
				}
				return array( 'locked' => false, 'os' => 'darwin', 'flag' => '' );

			case 'Windows':
				$attr = (string) @shell_exec( "attrib {$esc} 2>nul" );
				// Output prefix like "A  SHR  C:\path\file"
				if ( preg_match( '/^\s*[A-Za-z]*[RHS][A-Za-z]*\s+/i', $attr ) ) {
					return array( 'locked' => true, 'os' => 'windows', 'flag' => 'R+S+H' );
				}
				return array( 'locked' => false, 'os' => 'windows', 'flag' => '' );

			default:
				return array( 'locked' => false, 'os' => PHP_OS_FAMILY, 'flag' => '' );
		}
	}

	private function remediate_lock( string $file, array $detection ): bool {
		$esc = escapeshellarg( $file );
		switch ( $detection['os'] ) {
			case 'linux':
				// chattr -i needs CAP_LINUX_IMMUTABLE; PHP runs as www-data so
				// we route through sudo. The sudoers.d/smart-ids file grants
				// passwordless sudo for /usr/bin/chattr to www-data. -n fails
				// fast if sudo isn't available rather than blocking on a prompt.
				@shell_exec( "sudo -n chattr -i {$esc} 2>/dev/null" );
				$verify = (string) @shell_exec( "lsattr {$esc} 2>/dev/null" );
				return ! preg_match( '/^[a-zA-Z-]*i[a-zA-Z-]*\s+/', $verify );

			case 'darwin':
				@shell_exec( "chflags nouchg,noschg {$esc} 2>/dev/null" );
				$verify = (string) @shell_exec( "ls -lO {$esc} 2>/dev/null" );
				return false === stripos( $verify, 'uchg' ) && false === stripos( $verify, 'schg' );

			case 'windows':
				@shell_exec( "attrib -r -h -s {$esc} 2>nul" );
				$verify = (string) @shell_exec( "attrib {$esc} 2>nul" );
				return ! preg_match( '/^\s*[A-Za-z]*[RHS][A-Za-z]*\s+/i', $verify );

			default:
				return false;
		}
	}

	private function handle_locked_file( string $file, array $detection ): bool {
		global $wpdb;
		$remediated = $this->remediate_lock( $file, $detection );

		$wpdb->insert( $wpdb->prefix . 'sids_logs', array(
			'time'       => current_time( 'mysql' ),
			'event_type' => 'IMMUTABILITY_LOCK_DETECTED',
			'severity'   => 8,
			'details'    => wp_json_encode( array(
				'file'       => $file,
				'os'         => $detection['os'],
				'flag'       => $detection['flag'],
				'remediated' => $remediated,
			) ),
			'ip_address' => '',
		) ); // phpcs:ignore

		$notif = Smart_IDS::instance()->get_notifications();
		if ( ! $remediated ) {
			// Failure path — admin must act. Always tries to send (gated by
			// the 'immutability' toggle which defaults ON).
			if ( $notif && $notif->should_send( 'immutability', $file ) ) {
				$notif->email_admin(
					__( 'Smart-IDS Critical Alert: File Lock', 'smart-ids' ),
					sprintf(
						__( "The critical file %1\$s is locked at the OS level (%2\$s) and cannot be unlocked automatically.\n\nThis indicates either:\n  • a sophisticated compromise that has already gained kernel-level privileges, or\n  • the container has lost the LINUX_IMMUTABLE capability.\n\nReview the file manually and decide whether to:\n  1. Remove the lock manually (chattr -i %1\$s)\n  2. Restore the file from backup if you suspect tampering\n  3. Investigate how the lock got applied if you didn't set it.", 'smart-ids' ),
						$file,
						$detection['flag']
					)
				);
			}
		} else {
			// Success path — Smart-IDS detected AND cleared the lock without
			// human intervention. Off by default since this is "good news"
			// rather than urgent, but admins doing audits may want to see it.
			if ( $notif && $notif->should_send( 'immutability_remediated', $file ) ) {
				$notif->email_admin(
					__( 'Smart-IDS: File lock auto-remediated', 'smart-ids' ),
					sprintf(
						__( "Smart-IDS detected an OS-level lock on a critical file and removed it automatically — no further action needed.\n\nFile: %1\$s\nLock type: %2\$s\nDetected via: %3\$s\nAuto-remediation: success (file is now mutable again)\n\nThis usually means an attacker tried to make a file un-deletable (typical post-exploitation persistence trick). Smart-IDS's automatic chattr -i was successful, so the attacker's lock is gone.\n\nIf you didn't expect this lock, treat the file's contents as suspicious — even though we removed the chattr flag, the file's BYTES may have been modified. Cross-check with FIM Baseline → click 🔬 Inspect on this row in Layer 1.", 'smart-ids' ),
						$file,
						$detection['flag'],
						$detection['os']
					)
				);
			}
		}
		return (bool) $remediated;
	}
}
