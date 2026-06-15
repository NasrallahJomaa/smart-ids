<?php
/**
 * Smart-IDS Utilities
 *
 * @package Smart_IDS
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Smart_IDS_Utils {

	public static function get_client_ip(): string {
		$keys = array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'REMOTE_ADDR' );
		foreach ( $keys as $key ) {
			if ( ! empty( $_SERVER[ $key ] ) ) {
				$ips = explode( ',', sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) ) );
				$ip  = trim( $ips[0] );
				if ( filter_var( $ip, FILTER_VALIDATE_IP ) ) {
					return $ip;
				}
			}
		}
		return '0.0.0.0';
	}

	public static function hash_file_sha256( string $path ): string {
		return hash_file( 'sha256', $path );
	}

	public static function is_private_ip( string $ip ): bool {
		return false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
	}

	/**
	 * The timezone the admin chose for displaying Smart-IDS log times
	 * (Settings → Display). Empty option = follow WordPress's own timezone.
	 * Always returns a valid DateTimeZone; falls back to WP's on a bad value.
	 */
	public static function display_timezone(): DateTimeZone {
		$tz = (string) get_option( 'smart_ids_timezone', '' );
		if ( '' !== $tz ) {
			try {
				return new DateTimeZone( $tz );
			} catch ( Exception $e ) {
				// fall through to WP timezone on an invalid identifier
			}
		}
		return wp_timezone();
	}

	/**
	 * Render a stored timestamp in the admin-chosen display timezone.
	 *
	 * @param string $stored The stored datetime string.
	 * @param string $from   Source timezone of $stored: 'utc' for values
	 *                       written with gmdate() (the Layer 0 traffic log),
	 *                       'wp' for values written with current_time('mysql')
	 *                       (all DB log tables).
	 * @return string Formatted 'Y-m-d H:i:s' in the display timezone, or the
	 *                original string if it can't be parsed.
	 */
	public static function display_time( string $stored, string $from = 'utc' ): string {
		if ( '' === $stored ) {
			return '';
		}
		try {
			$from_tz = ( 'wp' === $from ) ? wp_timezone() : new DateTimeZone( 'UTC' );
			$dt = new DateTime( $stored, $from_tz );
			$dt->setTimezone( self::display_timezone() );
			return $dt->format( 'Y-m-d H:i:s' );
		} catch ( Exception $e ) {
			return $stored;
		}
	}
}
