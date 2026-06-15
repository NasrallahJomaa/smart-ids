<?php
/**
 * Smart-IDS uninstall routine.
 *
 * Runs automatically when the plugin is DELETED from the WordPress admin
 * (WordPress looks for an uninstall.php in the plugin root). Removes every
 * trace of the plugin: database tables, options (INCLUDING the encrypted
 * LLM/ML API keys), transients, scheduled cron events, and the deployed
 * honeytoken trap file.
 *
 * This file is intentionally self-contained: WordPress loads it WITHOUT
 * bootstrapping the plugin, so it must not depend on the plugin's classes
 * or its runtime constants.
 *
 * @package Smart_IDS
 */

// Guard: only ever execute inside WordPress's uninstall context.
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

if ( ! function_exists( 'sids_uninstall_cleanup' ) ) {
	/**
	 * Full per-site cleanup. Called once on single-site installs and once per
	 * blog on multisite (inside switch_to_blog()).
	 */
	function sids_uninstall_cleanup() {
		global $wpdb;

		// 1. Drop all plugin tables.
		$tables = array(
			'sids_logs', 'sids_fim_hashes', 'sids_ip_blocks', 'sids_blocklist',
			'sids_verdict_cache', 'sids_pending_scans', 'sids_attack_log',
			'sids_notifications', 'sids_deception_log',
		);
		foreach ( $tables as $t ) {
			$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}{$t}" ); // phpcs:ignore
		}

		// 2. Remove the deployed honeytoken trap file. Read its name BEFORE the
		//    options are deleted; format mirrors Smart_IDS_HoneyToken::get_uuid_name().
		$uuid = get_option( 'smart_ids_honeytoken_uuid' );
		if ( $uuid ) {
			$trap = ABSPATH . $uuid . '-backup.sql.php';
			if ( file_exists( $trap ) ) {
				@unlink( $trap );
			}
		}

		// 3. Delete ALL plugin options — including smart_ids_ml_api_key and the
		//    encrypted smart_ids_llm_api_key_enc, which must not survive removal.
		$wpdb->query( $wpdb->prepare(
			"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s",
			$wpdb->esc_like( 'smart_ids_' ) . '%'
		) ); // phpcs:ignore

		// 4. Purge plugin transients (values + timeouts) for both key prefixes
		//    used by the plugin: `sids_` (throttles, scan status) and `smart_ids_`.
		foreach ( array( 'sids_', 'smart_ids_' ) as $prefix ) {
			$esc = $wpdb->esc_like( $prefix );
			$wpdb->query( $wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
				'_transient_' . $esc . '%',
				'_transient_timeout_' . $esc . '%'
			) ); // phpcs:ignore
		}

		// 5. Clear any scheduled cron events the plugin registered.
		foreach ( array(
			'smart_ids_fim_cron_hook',
			'smart_ids_active_defense_cron',
			'smart_ids_cleanup_logs',
			'smart_ids_interceptor_sync_cron',
			'smart_ids_hourly_safety_resync',
		) as $hook ) {
			wp_clear_scheduled_hook( $hook );
		}
	}
}

// Multisite-aware: clean every blog so no site is left with orphan rows.
if ( is_multisite() ) {
	$blog_ids = get_sites( array( 'fields' => 'ids', 'number' => 0 ) );
	foreach ( $blog_ids as $blog_id ) {
		switch_to_blog( $blog_id );
		sids_uninstall_cleanup();
		restore_current_blog();
	}
} else {
	sids_uninstall_cleanup();
}
