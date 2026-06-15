<?php
/**
 * Smart-IDS ML API Client
 *
 * @package Smart_IDS
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Smart_IDS_ML_Client {

	private static $instance = null;
	private $api_url = 'http://smart-ids-ml-engine:5000/analyze';
	private $api_key = '';

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {
		$this->api_url = get_option( 'smart_ids_ml_api_url', $this->api_url );
		$this->api_key = get_option( 'smart_ids_ml_api_key', '' );
	}

	public function init(): void {}

	public function analyze( string $file_path, string $content ): array {
		$payload = wp_json_encode( array( 'file_content' => base64_encode( $content ), 'file_path' => $file_path ) );
		$response = wp_remote_post( $this->api_url, array(
			'body'    => $payload,
			'headers' => array( 'Content-Type' => 'application/json', 'X-Smart-IDS-Key' => $this->api_key ),
			'timeout' => 5,
		) );
		if ( is_wp_error( $response ) ) {
			$err = $response->get_error_message();
			// Opt-in email. Fixed dedupe key collapses a mass-scan storm (engine
			// down → every file errors) into one heads-up per hour.
			$notif = Smart_IDS::instance()->get_notifications();
			if ( $notif && method_exists( $notif, 'notify_event' ) ) {
				$notif->notify_event(
					'ml_timeout',
					'ml_engine',
					__( 'ML engine unreachable / timed out', 'smart-ids' ),
					sprintf( __( "Smart-IDS could not reach the ML engine during analysis. While it is down, files cannot be scored (Layer 0 fails open).\n\nEndpoint: %s\nError: %s\n\nCheck the ml-engine container.", 'smart-ids' ), $this->api_url, $err )
				);
			}
			return array( 'error' => $err );
		}
		$body = wp_remote_retrieve_body( $response );
		$data = json_decode( $body, true );
		return is_array( $data ) ? $data : array( 'error' => 'Invalid response' );
	}

	public function is_healthy(): bool {
		$response = wp_remote_get( str_replace( '/analyze', '/health', $this->api_url ), array( 'timeout' => 2 ) );
		return ! is_wp_error( $response ) && 200 === wp_remote_retrieve_response_code( $response );
	}
}
