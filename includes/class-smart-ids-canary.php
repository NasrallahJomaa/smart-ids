<?php
/**
 * Smart-IDS Canary
 *
 * @package Smart_IDS
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Smart_IDS_Canary {

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	public function init(): void {}

	public static function deploy(): void {
		$content = "<?php\n// Database Backup\n";
		$content .= "define( 'DB_NAME', 'wp_canary_db' );\n";
		$content .= "define( 'DB_USER', 'wp_canary_user' );\n";
		$content .= "define( 'DB_PASSWORD', 'canary_" . wp_generate_uuid4() . "' );\n";
		$content .= "define( 'DB_HOST', 'localhost' );\n";

		$path = ABSPATH . 'wp-config-backup.php';
		if ( ! file_exists( $path ) ) {
			file_put_contents( $path, $content );
		}

		$env_content = "DB_NAME=wp_canary_db\nDB_USER=wp_canary_user\nDB_PASSWORD=canary_" . wp_generate_uuid4() . "\n";
		$env_path = ABSPATH . '.env.bak';
		if ( ! file_exists( $env_path ) ) {
			file_put_contents( $env_path, $env_content );
		}
	}

	public static function remove(): void {
		$files = array( ABSPATH . 'wp-config-backup.php', ABSPATH . '.env.bak' );
		foreach ( $files as $file ) {
			if ( file_exists( $file ) ) {
				@unlink( $file );
			}
		}
	}
}
