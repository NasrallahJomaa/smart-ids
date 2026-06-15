<?php
/**
 * Smart-IDS Quarantine Manager
 *
 * Quarantine file movement, release, purge.
 *
 * @package Smart_IDS
 * @since 1.0.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Smart_IDS_Quarantine {

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	public function init(): void {}

	/**
	 * Quarantine a file by moving it to a .smartids-quarantine suffixed path
	 * and storing base64-encoded content.
	 *
	 * Refuses to act on PROTECTED paths (wp-config.php, wp-load.php, our own
	 * plugin dir, etc.) as a defense-in-depth backstop. Normally the Decision
	 * engine short-circuits before reaching here, but if any caller invokes
	 * quarantine_file() directly we still refuse for these paths.
	 */
	public static function quarantine_file( string $file_path, string $file_hash = '' ): bool {
		if ( ! file_exists( $file_path ) ) {
			return false;
		}
		if ( class_exists( 'Smart_IDS_Decision' ) && Smart_IDS_Decision::is_protected_path( $file_path ) ) {
			error_log( '[Smart-IDS] Refused to quarantine PROTECTED path: ' . $file_path );
			return false;
		}
		$qpath = $file_path . '.smartids-quarantine';
		$data  = base64_encode( file_get_contents( $file_path ) );
		$result = file_put_contents( $qpath, $data, LOCK_EX );
		if ( false !== $result ) {
			@unlink( $file_path );
		}
		return false !== $result;
	}

	/**
	 * Release a quarantined file back to its original path.
	 */
	public static function release( string $file_path ): bool {
		$qpath = $file_path . '.smartids-quarantine';
		if ( ! file_exists( $qpath ) ) {
			return false;
		}
		$raw = file_get_contents( $qpath );
		$decoded = base64_decode( $raw, true );
		if ( false !== $decoded && strlen( $decoded ) > 0 ) {
			$raw = $decoded;
		}
		$result = file_put_contents( $file_path, $raw, LOCK_EX );
		if ( false !== $result ) {
			@unlink( $qpath );
		}
		return false !== $result;
	}

	/**
	 * Restore every quarantined file to its original path (undoes the quarantine).
	 * Iterates sids_blocklist for rows with quarantine status and calls release()
	 * on each. Safe to call repeatedly — release() no-ops if the .smartids-quarantine
	 * shadow file is missing.
	 *
	 * @return array {restored:int, missing:int, scanned:int}
	 */
	public static function restore_all(): array {
		global $wpdb;
		$rows = $wpdb->get_results(
			"SELECT file_path FROM {$wpdb->prefix}sids_blocklist
			  WHERE status IN ('pending_quarantine','quarantined','llm_confirmed_malicious','pending_block')"
		); // phpcs:ignore
		$stats = array( 'restored' => 0, 'missing' => 0, 'scanned' => count( $rows ) );
		foreach ( $rows as $r ) {
			$qpath = $r->file_path . '.smartids-quarantine';
			if ( ! file_exists( $qpath ) ) {
				$stats['missing']++;
				continue;
			}
			if ( self::release( $r->file_path ) ) {
				$stats['restored']++;
			}
		}
		return $stats;
	}

	/**
	 * Permanently delete every quarantined file shadow (DESTRUCTIVE).
	 * Iterates sids_blocklist for rows with a .smartids-quarantine companion
	 * and unlinks each. Originals are NOT restored. Use only when you've
	 * confirmed the quarantined files are real malware and don't want them
	 * back at the original path.
	 *
	 * @return array {purged:int, missing:int, scanned:int}
	 */
	public static function purge_all_quarantined(): array {
		global $wpdb;
		$rows = $wpdb->get_results(
			"SELECT file_path FROM {$wpdb->prefix}sids_blocklist
			  WHERE status IN ('pending_quarantine','quarantined','llm_confirmed_malicious','pending_block','llm_block')"
		); // phpcs:ignore
		$stats = array( 'purged' => 0, 'missing' => 0, 'scanned' => count( $rows ) );
		foreach ( $rows as $r ) {
			$qpath = $r->file_path . '.smartids-quarantine';
			if ( ! file_exists( $qpath ) ) {
				$stats['missing']++;
				continue;
			}
			if ( @unlink( $qpath ) ) {
				$stats['purged']++;
			}
		}
		return $stats;
	}

	/**
	 * @deprecated since 1.1.0 — the old behaviour deleted Layer 0 deployment
	 * files (smart-ids-prepend.php, .htaccess, config.php, JSON flat files)
	 * instead of touching quarantines. Use restore_all() or
	 * purge_all_quarantined() instead. Kept as a no-op so any external caller
	 * doesn't error out, but it no longer destroys anything.
	 */
	public static function purge_all(): void {
		// Intentionally empty. See restore_all() and purge_all_quarantined().
	}
}
