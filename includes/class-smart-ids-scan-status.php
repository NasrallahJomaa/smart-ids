<?php
/**
 * Smart-IDS Scan Status
 *
 * Transient-backed progress tracker for long-running scanners.
 * One row per scan_type (e.g. fim_scan, active_defense, immutability, full_sweep).
 *
 * @package Smart_IDS
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Smart_IDS_Scan_Status {

	const TTL          = 300; // 5 min
	const TRANSIENT_FMT = 'sids_scan_progress_%s';
	const LOG_MAX      = 50;  // keep last 50 console lines

	public static function instance() {
		return new self();
	}

	public function init(): void {}

	public static function start( string $type, int $total = 0, string $label = '' ): void {
		set_transient(
			self::key( $type ),
			array(
				'type'        => $type,
				'state'       => 'running',
				'started_at'  => microtime( true ),
				'updated_at'  => microtime( true ),
				'step'        => $label ?: __( 'Starting…', 'smart-ids' ),
				'current'     => '',
				'files_done'  => 0,
				'files_total' => $total,
				'percent'     => 0,
				'log'         => array( self::stamp() . ' ' . sprintf( 'Start %s', $type ) ),
				'errors'      => array(),
				'summary'     => null,
			),
			self::TTL
		);
	}

	public static function step( string $type, string $label, int $done, int $total = 0, string $current = '' ): void {
		$row = self::get( $type );
		if ( ! is_array( $row ) ) {
			self::start( $type, $total, $label );
			$row = self::get( $type );
		}
		$row['step']        = $label;
		$row['current']     = $current;
		$row['files_done']  = $done;
		if ( $total > 0 ) {
			$row['files_total'] = $total;
		}
		$row['percent']    = $row['files_total'] > 0 ? (int) round( min( 100, ( $done / max( 1, $row['files_total'] ) ) * 100 ) ) : 0;
		$row['updated_at'] = microtime( true );
		// Append to log only on step transitions to keep noise low.
		$last = end( $row['log'] );
		$line = self::stamp() . ' ' . $label . ( $current ? ' — ' . self::shorten( $current ) : '' );
		if ( $last !== $line ) {
			$row['log'][] = $line;
			if ( count( $row['log'] ) > self::LOG_MAX ) {
				$row['log'] = array_slice( $row['log'], -self::LOG_MAX );
			}
		}
		set_transient( self::key( $type ), $row, self::TTL );
	}

	public static function error( string $type, string $message ): void {
		$row = self::get( $type );
		if ( ! is_array( $row ) ) {
			return;
		}
		$row['errors'][]   = $message;
		$row['log'][]      = self::stamp() . ' [error] ' . $message;
		$row['updated_at'] = microtime( true );
		set_transient( self::key( $type ), $row, self::TTL );
	}

	public static function complete( string $type, array $summary = array() ): void {
		$row = self::get( $type );
		if ( ! is_array( $row ) ) {
			return;
		}
		$row['state']      = 'complete';
		$row['percent']    = 100;
		$row['step']       = __( 'Complete', 'smart-ids' );
		$row['current']    = '';
		$row['summary']    = $summary;
		$row['updated_at'] = microtime( true );
		$row['duration']   = round( microtime( true ) - $row['started_at'], 2 );
		$row['log'][]      = self::stamp() . ' Done in ' . $row['duration'] . 's';
		// Keep complete state longer so the UI can read the summary.
		set_transient( self::key( $type ), $row, self::TTL );
	}

	public static function fail( string $type, string $message ): void {
		$row = self::get( $type );
		if ( ! is_array( $row ) ) {
			return;
		}
		$row['state']      = 'failed';
		$row['step']       = $message;
		$row['updated_at'] = microtime( true );
		$row['log'][]      = self::stamp() . ' [FAILED] ' . $message;
		set_transient( self::key( $type ), $row, self::TTL );
	}

	public static function get( string $type ) {
		$row = get_transient( self::key( $type ) );
		return is_array( $row ) ? $row : null;
	}

	public static function clear( string $type ): void {
		delete_transient( self::key( $type ) );
	}

	private static function key( string $type ): string {
		return sprintf( self::TRANSIENT_FMT, sanitize_key( $type ) );
	}

	private static function stamp(): string {
		return '[' . gmdate( 'H:i:s' ) . ']';
	}

	private static function shorten( string $s, int $max = 80 ): string {
		if ( strlen( $s ) <= $max ) {
			return $s;
		}
		return '…' . substr( $s, -$max + 1 );
	}
}
