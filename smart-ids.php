<?php
/**
 * Plugin Name: Smart-IDS
 * Plugin URI: https://github.com/NasrallahJomaa/smart-ids
 * Description: 5-Layer Hybrid Intrusion Detection System for WordPress with ML-powered threat detection.
 * Version: 1.1.43
 * Author: Nasrallah Jomaa & Ahmed Garma
 * Author URI: https://github.com/NasrallahJomaa
 * License: GPL v2 or later
 * License URI: https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain: smart-ids
 * Domain Path: /languages
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'SMART_IDS_VERSION', '1.1.43' );
define( 'SMART_IDS_PLUGIN_BASENAME', plugin_basename( __FILE__ ) );
define( 'SMART_IDS_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'SMART_IDS_PLUGIN_URL', plugin_dir_url( __FILE__ ) );

function activate_smart_ids() {
	require_once SMART_IDS_PLUGIN_DIR . 'includes/class-smart-ids.php';
	Smart_IDS::activate();
}

function deactivate_smart_ids() {
	require_once SMART_IDS_PLUGIN_DIR . 'includes/class-smart-ids.php';
	Smart_IDS::deactivate();
}

register_activation_hook( __FILE__, 'activate_smart_ids' );
register_deactivation_hook( __FILE__, 'deactivate_smart_ids' );

function run_smart_ids() {
	if ( ! defined( 'DISALLOW_FILE_EDIT' ) && get_option( 'smart_ids_disallow_file_edit', true ) ) {
		define( 'DISALLOW_FILE_EDIT', true );
	}
	require_once SMART_IDS_PLUGIN_DIR . 'includes/class-smart-ids.php';
	$plugin = Smart_IDS::instance();
	$plugin->init();
}
run_smart_ids();
