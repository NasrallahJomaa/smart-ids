<?php
/**
 * Smart-IDS System Cron FIM Scanner
 * 
 * This script is intended to be run by the OS cron (e.g., every 1 minute)
 * to perform File Integrity Monitoring independently of website traffic.
 * 
 * Usage: php /path/to/wp-content/plugins/smart-ids/bin/fim-scan.php
 */

if ( php_sapi_name() !== 'cli' ) {
	die( "This script can only be run from the command line.\n" );
}

// Find WordPress root
$dir = dirname( __FILE__ );
$wp_load = '';

// Walk up the tree to find wp-load.php
for ( $i = 0; $i < 5; $i++ ) {
	if ( file_exists( $dir . '/wp-load.php' ) ) {
		$wp_load = $dir . '/wp-load.php';
		break;
	}
	$dir = dirname( $dir );
}

if ( empty( $wp_load ) ) {
	die( "Could not find wp-load.php. Please ensure this script is inside a WordPress installation.\n" );
}

// Bootstrap WordPress
require_once $wp_load;

// Verify Smart-IDS is active
if ( ! class_exists( 'Smart_IDS' ) || ! class_exists( 'Smart_IDS_FIM' ) ) {
	die( "Smart-IDS plugin is not active.\n" );
}

// Run the scan
echo "Starting Smart-IDS File Integrity Monitor scan...\n";
Smart_IDS_FIM::instance()->run_full_scan();
echo "Scan complete.\n";
