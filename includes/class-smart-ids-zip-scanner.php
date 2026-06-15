<?php
/**
 * Smart-IDS ZIP Scanner
 *
 * @package Smart_IDS
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Smart_IDS_Zip_Scanner {

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	public function init(): void {
		add_filter( 'upgrader_pre_install', array( $this, 'scan_zip_before_install' ), 10, 2 );
	}

	public function scan_zip_before_install( $response, $extra_args ) {
		if ( is_wp_error( $response ) ) {
			return $response;
		}

		$upgrader = $extra_args['upgrader'] ?? null;
		if ( ! $upgrader || empty( $upgrader->skin->result['destination_name'] ) ) {
			return $response;
		}

		$package = $upgrader->package ?? '';
		if ( empty( $package ) || ! file_exists( $package ) ) {
			return $response;
		}

		$ml = Smart_IDS::instance()->get_ml_client();
		if ( ! $ml ) {
			return $response;
		}

		$zip = new ZipArchive();
		if ( true === $zip->open( $package ) ) {
			for ( $i = 0; $i < $zip->numFiles; $i++ ) {
				$name = $zip->getNameIndex( $i );
				if ( ! str_ends_with( strtolower( $name ), '.php' ) ) {
					continue;
				}

				$content = $zip->getFromIndex( $i );
				if ( ! $content ) {
					continue;
				}

				$result = $ml->analyze( $name, $content );
				if ( isset( $result['error'] ) ) {
					continue;
				}

				$rf = isset( $result['rf_score'] ) ? (float) $result['rf_score'] : 0.0;
				$ng = isset( $result['ng_score'] ) ? (float) $result['ng_score'] : 0.0;
				$mean = ( $rf + $ng ) / 2.0;

				if ( $mean >= 0.85 ) {
					$zip->close();
					global $wpdb;
					$wpdb->insert( $wpdb->prefix . 'sids_logs', array(
						'time'       => current_time( 'mysql' ),
						'event_type' => 'ZIP_SCAN_MALWARE_BLOCKED',
						'severity'   => 9,
						'details'    => wp_json_encode( array( 'package' => basename( $package ), 'malicious_file' => $name, 'rf' => $rf, 'ng' => $ng ) ),
						'ip_address' => Smart_IDS_Utils::get_client_ip(),
					) ); // phpcs:ignore
					return new WP_Error( 'smart_ids_malware_detected', sprintf( __( 'Smart-IDS aborted installation: Malicious code detected inside %s', 'smart-ids' ), esc_html( $name ) ) );
				}
			}
			$zip->close();
		}

		return $response;
	}
}
