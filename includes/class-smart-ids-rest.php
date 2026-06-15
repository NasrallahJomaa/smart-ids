<?php
/**
 * Smart-IDS REST API Controller
 *
 * Routes async scans, quarantine actions, HMAC review links, LLM probes, ML retraining.
 *
 * @package Smart_IDS
 * @since 1.0.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Smart_IDS_REST {

	private static $instance = null;
	const NAMESPACE = 'smart-ids/v1';

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	public function init(): void {
		add_action( 'rest_api_init', array( $this, 'register_routes' ) );
	}

	public function register_routes(): void {
		register_rest_route( self::NAMESPACE, '/async-scan', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'handle_async_scan' ),
			'permission_callback' => '__return_true',
		) );
		register_rest_route( self::NAMESPACE, '/review', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'handle_review' ),
			'permission_callback' => '__return_true',
		) );
		register_rest_route( self::NAMESPACE, '/quarantine/(?P<id>\d+)/release', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'handle_quarantine_release' ),
			'permission_callback' => function () {
				return current_user_can( 'manage_options' );
			},
		) );
		register_rest_route( self::NAMESPACE, '/quarantine/(?P<id>\d+)/purge', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'handle_quarantine_purge' ),
			'permission_callback' => function () {
				return current_user_can( 'manage_options' );
			},
		) );
		register_rest_route( self::NAMESPACE, '/quarantine/(?P<id>\d+)/confirm-block', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'handle_quarantine_confirm_block' ),
			'permission_callback' => function () {
				return current_user_can( 'manage_options' );
			},
		) );
		register_rest_route( self::NAMESPACE, '/scan/trigger', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'handle_scan_trigger' ),
			'permission_callback' => function () {
				return current_user_can( 'manage_options' );
			},
		) );
		register_rest_route( self::NAMESPACE, '/deception-event', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'handle_deception_event' ),
			'permission_callback' => '__return_true',
		) );
		register_rest_route( self::NAMESPACE, '/hold-result', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'handle_hold_result' ),
			'permission_callback' => '__return_true',
		) );
		register_rest_route( self::NAMESPACE, '/log', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'handle_log' ),
			'permission_callback' => '__return_true',
		) );

		// ── Admin-UI endpoints (manage_options required) ──
		$admin_only = function () {
			return current_user_can( 'manage_options' );
		};
		register_rest_route( self::NAMESPACE, '/health-strip', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_health_strip' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/dashboard-stats', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_dashboard_stats' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/pending-reviews', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_pending_reviews' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/activity-feed', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_activity_feed' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/purge-logs', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'handle_purge_logs' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/notifications-count', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_notifications_count' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/c2-surveillance', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_c2_surveillance' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/c2-surveillance/(?P<host>[a-zA-Z0-9._:-]+)', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_c2_surveillance_detail' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/c2-events', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_c2_events' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/traffic', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_traffic' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/c2-block', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'handle_c2_block' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/c2-unblock', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'handle_c2_unblock' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/threat-details', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_threat_details' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/test-ml', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_test_ml' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/test-llm', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'handle_test_llm' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/infrastructure-status', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_infrastructure_status' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/layer0-status', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_layer0_status' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/traps-status', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_traps_status' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/fim-baseline', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_fim_baseline' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/brute-force-jail', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_brute_force_jail' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/xai-lab', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_xai_lab' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/scan-status', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_scan_status' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/forensics-detail', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_forensics_detail' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/forensics-llm', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'handle_forensics_llm' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/forensics-ml', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'handle_forensics_ml' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/fs-tree', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_fs_tree' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/fim-inspect', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'handle_fim_inspect' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/fim-accept', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'handle_fim_accept' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/ip-block', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'handle_ip_block' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/ip-unblock', array(
			'methods'             => 'POST',
			'callback'            => array( $this, 'handle_ip_unblock' ),
			'permission_callback' => $admin_only,
		) );
		register_rest_route( self::NAMESPACE, '/report-data', array(
			'methods'             => 'GET',
			'callback'            => array( $this, 'handle_report_data' ),
			'permission_callback' => $admin_only,
		) );
	}

	public function handle_report_data( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;
		$days  = isset( $request['days'] ) ? max( 1, min( 365, (int) $request['days'] ) ) : 30;
		$since = gmdate( 'Y-m-d H:i:s', strtotime( "-{$days} days" ) );

		// 1. Attacks by type (sids_attack_log)
		$attack_rows = $wpdb->get_results( $wpdb->prepare(
			"SELECT attack_type AS k, COUNT(*) AS c
			   FROM {$wpdb->prefix}sids_attack_log
			  WHERE time >= %s
			  GROUP BY attack_type
			  ORDER BY c DESC",
			$since
		) ); // phpcs:ignore
		$attacks_by_type  = array();
		$attacks_total    = 0;
		foreach ( $attack_rows as $r ) {
			$attacks_by_type[] = array( 'label' => $r->k, 'count' => (int) $r->c );
			$attacks_total    += (int) $r->c;
		}

		// 2. Detection breakdown — which layer caught each blocklist entry.
		// Excludes manual_scan rows (those are user-driven inspections, not
		// system detections — counting them would skew the stats).
		$decision_rows = $wpdb->get_results( $wpdb->prepare(
			"SELECT decision AS k, COUNT(*) AS c
			   FROM {$wpdb->prefix}sids_blocklist
			  WHERE created_at >= %s
			    AND status != 'manual_scan'
			  GROUP BY decision",
			$since
		) ); // phpcs:ignore
		$detection_breakdown = array(
			'chain'       => 0,
			'strong'      => 0,
			'close'       => 0,
			'gray_llm'    => 0,
			'fim'         => 0,
			'layer0'      => 0,
			'scheduled'   => 0,
			'other'       => 0,
		);
		foreach ( $decision_rows as $r ) {
			$d = (string) $r->k;
			$c = (int) $r->c;
			if ( false !== strpos( $d, 'chain' ) )                                          { $detection_breakdown['chain']     += $c; }
			elseif ( false !== strpos( $d, 'strong_agree' ) )                              { $detection_breakdown['strong']    += $c; }
			elseif ( false !== strpos( $d, 'close_confidence' ) )                          { $detection_breakdown['close']     += $c; }
			elseif ( false !== strpos( $d, 'llm_' ) || false !== strpos( $d, 'gray' ) )    { $detection_breakdown['gray_llm']  += $c; }
			elseif ( 0 === strpos( $d, 'fim_' ) )                                          { $detection_breakdown['fim']       += $c; }
			elseif ( 0 === strpos( $d, 'layer0' ) )                                        { $detection_breakdown['layer0']    += $c; }
			elseif ( false !== strpos( $d, 'scheduled' ) )                                 { $detection_breakdown['scheduled'] += $c; }
			else                                                                            { $detection_breakdown['other']     += $c; }
		}

		// 3. LLM verdict distribution
		$llm_rows = $wpdb->get_results( $wpdb->prepare(
			"SELECT event_type AS k, COUNT(*) AS c
			   FROM {$wpdb->prefix}sids_logs
			  WHERE event_type IN ('LLM_BENIGN_RELEASE','LLM_MALICIOUS_BLOCK','LLM_QUARANTINE_HOLD')
			    AND time >= %s
			  GROUP BY event_type",
			$since
		) ); // phpcs:ignore
		$llm_verdicts = array( 'benign' => 0, 'malicious' => 0, 'suspicious' => 0 );
		foreach ( $llm_rows as $r ) {
			if ( 'LLM_BENIGN_RELEASE' === $r->k )   { $llm_verdicts['benign']    = (int) $r->c; }
			if ( 'LLM_MALICIOUS_BLOCK' === $r->k )  { $llm_verdicts['malicious'] = (int) $r->c; }
			if ( 'LLM_QUARANTINE_HOLD' === $r->k )  { $llm_verdicts['suspicious'] = (int) $r->c; }
		}

		// 4. Layer 0 score buckets over the window
		$l0_rows = $wpdb->get_results( $wpdb->prepare(
			"SELECT
				SUM(CASE WHEN score = 0 THEN 1 ELSE 0 END) AS b0,
				SUM(CASE WHEN score BETWEEN 1 AND 29 THEN 1 ELSE 0 END) AS b1_29,
				SUM(CASE WHEN score BETWEEN 30 AND 49 THEN 1 ELSE 0 END) AS b30_49,
				SUM(CASE WHEN score >= 50 THEN 1 ELSE 0 END) AS b50_plus
			   FROM {$wpdb->prefix}sids_pending_scans
			  WHERE created_at >= %s",
			$since
		) ); // phpcs:ignore
		$layer0_buckets = isset( $l0_rows[0] ) ? array(
			'silent' => (int) $l0_rows[0]->b0,
			'log'    => (int) $l0_rows[0]->b1_29,
			'async'  => (int) $l0_rows[0]->b30_49,
			'hold'   => (int) $l0_rows[0]->b50_plus,
		) : array( 'silent' => 0, 'log' => 0, 'async' => 0, 'hold' => 0 );

		// 5. Top attacker IPs
		$top_ips = $wpdb->get_results( $wpdb->prepare(
			"SELECT ip_address AS ip, COUNT(*) AS c
			   FROM {$wpdb->prefix}sids_attack_log
			  WHERE time >= %s AND ip_address != ''
			  GROUP BY ip_address
			  ORDER BY c DESC LIMIT 10",
			$since
		) ); // phpcs:ignore

		// 6. Daily activity timeline (for line chart)
		$timeline_rows = $wpdb->get_results( $wpdb->prepare(
			"SELECT DATE(time) AS d, COUNT(*) AS c
			   FROM {$wpdb->prefix}sids_attack_log
			  WHERE time >= %s
			  GROUP BY DATE(time)
			  ORDER BY d ASC",
			$since
		) ); // phpcs:ignore
		$timeline = array();
		foreach ( $timeline_rows as $r ) {
			$timeline[ $r->d ] = (int) $r->c;
		}
		// Fill missing days with zero so the line chart isn't gappy.
		$timeline_filled = array();
		for ( $i = $days - 1; $i >= 0; $i-- ) {
			$d = gmdate( 'Y-m-d', strtotime( "-{$i} days" ) );
			$timeline_filled[] = array( 'date' => $d, 'count' => isset( $timeline[ $d ] ) ? $timeline[ $d ] : 0 );
		}

		// 7. System state
		$activation = (string) get_option( 'smart_ids_activation_time', '' );
		$uptime_seconds = $activation ? max( 0, time() - strtotime( $activation . ' UTC' ) ) : 0;
		$fim_count      = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}sids_fim_hashes" );
		$last_fim_scan  = (string) $wpdb->get_var( "SELECT MAX(last_checked) FROM {$wpdb->prefix}sids_fim_hashes" );
		$ml_health = false;
		$ml = Smart_IDS::instance()->get_ml_client();
		if ( $ml ) { $ml_health = $ml->is_healthy(); }

		// 8. Model metrics — labelled HONESTLY as training-set numbers.
		$model_metrics = array(
			'random_forest' => array(
				'accuracy_training' => 0.9626,
				'features'          => 48,
				'estimators'        => 200,
				'note'              => 'Training-set accuracy on labeled corpus; production accuracy varies by traffic.',
			),
			'ngram' => array(
				'accuracy_training' => 0.9353,
				'algorithm'         => 'Logistic Regression on TF-IDF PHP tokens',
				'note'              => 'Training-set accuracy; ensemble weight 0.4.',
			),
			'ensemble' => array(
				'rf_weight' => 0.6,
				'ng_weight' => 0.4,
				'note'      => 'Final score = 0.6×RF + 0.4×N-gram.',
			),
		);

		// 9. Quick totals for the cover
		$totals = array(
			'attacks_blocked'    => $attacks_total,
			'files_quarantined'  => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}sids_blocklist WHERE created_at >= %s AND status IN ('pending_quarantine','quarantined','llm_block')", $since ) ),
			'files_blocked'      => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}sids_blocklist WHERE created_at >= %s AND status IN ('pending_block','llm_block')", $since ) ),
			'unique_attacker_ips' => (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(DISTINCT ip_address) FROM {$wpdb->prefix}sids_attack_log WHERE time >= %s AND ip_address != ''", $since ) ),
			'ips_in_jail'        => (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}sids_ip_blocks WHERE lockout_time > UTC_TIMESTAMP()" ),
		);

		return new WP_REST_Response( array(
			'generated_at'  => current_time( 'mysql' ),
			'site'          => array(
				'name'           => get_bloginfo( 'name' ),
				'url'            => home_url( '/' ),
				'plugin_version' => defined( 'SMART_IDS_VERSION' ) ? SMART_IDS_VERSION : '1.0.0',
				'wp_version'     => get_bloginfo( 'version' ),
			),
			'window'        => array( 'days' => $days, 'since' => $since ),
			'totals'        => $totals,
			'attacks_by_type'    => $attacks_by_type,
			'detection_breakdown' => $detection_breakdown,
			'llm_verdicts'  => $llm_verdicts,
			'layer0_buckets' => $layer0_buckets,
			'top_ips'       => $top_ips,
			'timeline'      => $timeline_filled,
			'system'        => array(
				'activation_time'   => $activation,
				'uptime_seconds'    => $uptime_seconds,
				'fim_files'         => $fim_count,
				'last_fim_scan'     => $last_fim_scan,
				'ml_health'         => $ml_health,
			),
			'model_metrics' => $model_metrics,
		), 200 );
	}

	const FEATURE_GROUPS = array(
		'entropy'      => array( 'global_entropy', 'max_window_entropy', 'std_window_entropy' ),
		'variables'    => array( 'avg_var_length', 'short_var_ratio', 'var_density' ),
		'chains'       => array( 'dangerous_chains_count' ),
		'suppressor'   => array( 'suppressor_count', 'suppressor_density' ),
		'risk_score'   => array( 'weighted_risk_score' ),
		'keywords'     => array( 'eval_count', 'shell_exec_count', 'system_count', 'exec_count', 'passthru_count', 'base64_decode_count', 'gzuncompress_count', 'str_rot13_count', 'file_get_contents_count', 'fopen_count', 'include_count', 'require_count' ),
		'goto'         => array( 'goto_count', 'label_count', 'goto_density' ),
		'hex'          => array( 'hex_string_count', 'hex_unique_patterns', 'hex_density' ),
		'obfuscation'  => array( 'has_deep_obfuscation' ),
		'new'          => array( 'chr_arithmetic_depth', 'local_file_read_eval', 'php_wrapper_count', 'dangerous_var_assignment_count', 'local_file_read_count' ),
		'ast'          => array( 'eval_node_density', 'shell_exec_node_density', 'dynamic_call_density', 'include_node_density', 'require_node_density', 'call_user_func_density', 'variable_function_call_count', 'array_function_call_count', 'function_definition_count', 'class_definition_count', 'conditional_density', 'loop_density', 'string_concat_density', 'base64_node_density' ),
		'wp_domain'    => array( 'has_plugin_header', 'has_theme_header', 'wp_action_count', 'wp_filter_count', 'wp_hook_density', 'wp_function_count', 'wp_constant_count', 'wp_textdomain_count', 'wp_nonce_count', 'wpdb_call_count' ),
	);

	public function handle_forensics_detail( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;
		$id = isset( $request['id'] ) ? (int) $request['id'] : 0;
		if ( ! $id ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Missing id' ), 400 );
		}

		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}sids_blocklist WHERE id = %d", $id ) ); // phpcs:ignore
		if ( ! $row ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Not found' ), 404 );
		}

		// Resolve the quarantined / original content for analysis + display.
		$qpath   = $row->file_path . '.smartids-quarantine';
		$content = '';
		$available = false;
		if ( file_exists( $qpath ) ) {
			$raw = (string) @file_get_contents( $qpath );
			$decoded = base64_decode( $raw, true );
			if ( false !== $decoded && '' !== $decoded ) {
				$content = $decoded;
			} else {
				$content = $raw;
			}
			$available = true;
		} elseif ( file_exists( $row->file_path ) ) {
			$content   = (string) @file_get_contents( $row->file_path );
			$available = '' !== $content;
		}

		// Feature vector via ML engine (only if content is available).
		$features = array();
		$feature_groups = array();
		$ml_error = '';
		if ( $available && '' !== $content ) {
			$ml = Smart_IDS::instance()->get_ml_client();
			if ( $ml ) {
				$result = $ml->analyze( $row->file_path, $content );
				if ( isset( $result['error'] ) ) {
					$ml_error = (string) $result['error'];
				} elseif ( isset( $result['features'] ) && is_array( $result['features'] ) ) {
					$features = $result['features'];
					foreach ( self::FEATURE_GROUPS as $group => $keys ) {
						$feature_groups[ $group ] = array();
						foreach ( $keys as $k ) {
							$feature_groups[ $group ][ $k ] = isset( $features[ $k ] ) ? (float) $features[ $k ] : 0.0;
						}
					}
				}
			}
		}

		// Decision route metadata — mark which branch actually fired.
		$rf  = (float) $row->rf_score;
		$ng  = (float) $row->ng_score;
		$mean = ( $rf + $ng ) / 2.0;
		$gap  = abs( $rf - $ng );
		$dec = (string) $row->decision;
		$is_chain        = false !== strpos( $dec, 'chain' );
		$is_strong       = false !== strpos( $dec, 'strong_agree' ) || ( $rf >= 0.85 && $ng >= 0.85 );
		$is_close        = false !== strpos( $dec, 'close_confidence' ) || ( $mean >= 0.85 && $gap <= 0.10 );
		$is_gray         = false !== strpos( $dec, 'gray_zone' ) || ( $mean >= 0.60 && ! $is_strong && ! $is_close );
		$is_pass         = false !== strpos( $dec, 'below_threshold' ) || $mean < 0.60;
		$is_llm_benign   = false !== strpos( $dec, 'llm_benign' );
		$is_llm_malicious = false !== strpos( $dec, 'llm_malicious' );
		$rules = array(
			array( 'id' => 'chain',            'label' => 'chain detector match', 'arrow' => 'BLOCK', 'active' => $is_chain ),
			array( 'id' => 'strong_agree',     'label' => 'RF ≥ 0.85 AND NG ≥ 0.85', 'arrow' => 'BLOCK', 'active' => ! $is_chain && $is_strong ),
			array( 'id' => 'close_confidence', 'label' => 'mean(RF, NG) ≥ 0.85 AND |RF − NG| ≤ 0.10', 'arrow' => 'BLOCK', 'active' => ! $is_chain && ! $is_strong && $is_close ),
			array( 'id' => 'gray_zone',        'label' => 'mean(RF, NG) ≥ 0.60 (else)', 'arrow' => 'QUARANTINE + LLM', 'active' => ! $is_chain && ! $is_strong && ! $is_close && $is_gray ),
			array( 'id' => 'below_threshold',  'label' => 'mean(RF, NG) < 0.60', 'arrow' => 'PASS + cache', 'active' => $is_pass ),
		);

		// Cached LLM verdict — look up the most recent LLM event for this file path.
		$llm_log = $wpdb->get_row( $wpdb->prepare(
			"SELECT time, event_type, details FROM {$wpdb->prefix}sids_logs
			  WHERE event_type IN ('LLM_BENIGN_RELEASE','LLM_MALICIOUS_BLOCK','LLM_QUARANTINE_HOLD')
			    AND details LIKE %s
			  ORDER BY time DESC LIMIT 1",
			'%' . $wpdb->esc_like( $row->file_path ) . '%'
		) ); // phpcs:ignore
		$llm = array( 'cached' => false );
		if ( $llm_log ) {
			$d = json_decode( $llm_log->details, true );
			$llm = array(
				'cached'    => true,
				'event'     => $llm_log->event_type,
				'verdict'   => $d['llm_verdict'] ?? ( 'LLM_BENIGN_RELEASE' === $llm_log->event_type ? 'benign' : ( 'LLM_MALICIOUS_BLOCK' === $llm_log->event_type ? 'malicious' : 'suspicious' ) ),
				'reason'    => $d['reason']      ?? '',
				'logged_at' => $llm_log->time,
			);
		} elseif ( $is_llm_benign || $is_llm_malicious ) {
			$llm['verdict'] = $is_llm_benign ? 'benign' : 'malicious';
		}

		$lines = '' !== $content ? substr_count( $content, "\n" ) + 1 : 0;
		$preview_size = 50 * 1024; // 50KB cap for UI
		$preview = $available ? substr( $content, 0, $preview_size ) : '';

		return new WP_REST_Response( array(
			'blocklist'     => array(
				'id'           => (int) $row->id,
				'file_path'    => $row->file_path,
				'basename'     => basename( $row->file_path ),
				'file_hash'    => $row->file_hash,
				'status'       => $row->status,
				'rf_score'     => $rf,
				'ng_score'     => $ng,
				'max'          => $max,
				'gap'          => $gap,
				'decision'     => $dec,
				'ip_address'   => $row->ip_address,
				'created_at'   => Smart_IDS_Utils::display_time( (string) $row->created_at, 'wp' ),
			),
			'decision_route' => array(
				'rules'   => $rules,
				'summary' => $this->describe_route( $dec, $rf, $ng ),
			),
			'features'       => $features,
			'feature_groups' => $feature_groups,
			'ml_error'       => $ml_error,
			'llm'            => $llm,
			'content'        => array(
				'available' => $available,
				'lines'     => $lines,
				'size'      => '' !== $content ? strlen( $content ) : 0,
				'truncated' => '' !== $content && strlen( $content ) > $preview_size,
				'preview'   => $preview,
				'in_quarantine' => file_exists( $qpath ),
			),
		), 200 );
	}

	public function handle_forensics_llm( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;
		$params = $request->get_json_params();
		$id     = isset( $params['id'] ) ? (int) $params['id'] : 0;
		if ( ! $id ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Missing id' ), 400 );
		}
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}sids_blocklist WHERE id = %d", $id ) ); // phpcs:ignore
		if ( ! $row ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Not found' ), 404 );
		}
		$llm = Smart_IDS::instance()->get_llm_client();
		if ( ! $llm || ! $llm->is_enabled() ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'LLM disabled in settings' ), 200 );
		}

		// Locate a readable copy.
		$qpath = $row->file_path . '.smartids-quarantine';
		$source_path = file_exists( $qpath ) ? $qpath : $row->file_path;
		if ( ! file_exists( $source_path ) ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'File not available for re-analysis' ), 200 );
		}

		// If the quarantine file is base64'd, decode it to a temp file for the LLM client.
		$decoded_tmp = null;
		$target = $source_path;
		if ( $source_path === $qpath ) {
			$raw = (string) @file_get_contents( $qpath );
			$decoded = base64_decode( $raw, true );
			if ( false !== $decoded && '' !== $decoded ) {
				$decoded_tmp = wp_tempnam( 'sids-forensics-llm' );
				file_put_contents( $decoded_tmp, $decoded );
				$target = $decoded_tmp;
			}
		}

		$started = microtime( true );
		$result  = $llm->verify( $target );
		$latency_ms = (int) round( ( microtime( true ) - $started ) * 1000 );
		if ( $decoded_tmp ) {
			@unlink( $decoded_tmp );
		}

		$verdict = $result['verdict'] ?? 'uncertain';
		$reason  = $result['reason']  ?? '';

		// Persist as a log event so /forensics-detail's cache lookup picks it up next time.
		$wpdb->insert( $wpdb->prefix . 'sids_logs', array(
			'time'       => current_time( 'mysql' ),
			'event_type' => 'LLM_QUARANTINE_HOLD',
			'severity'   => 5,
			'details'    => wp_json_encode( array(
				'file'        => $row->file_path,
				'rf'          => (float) $row->rf_score,
				'ng'          => (float) $row->ng_score,
				'llm_verdict' => $verdict,
				'reason'      => $reason,
				'source'      => 'admin_reanalyze',
			) ),
			'ip_address' => Smart_IDS_Utils::get_client_ip(),
		) ); // phpcs:ignore

		return new WP_REST_Response( array(
			'status'     => 'ok',
			'verdict'    => $verdict,
			'reason'     => $reason,
			'latency_ms' => $latency_ms,
			'provider'   => $llm->get_provider(),
			'model'      => $llm->get_model(),
		), 200 );
	}

	/**
	 * Re-run the ML engine for a quarantined/blocklisted file. Returns the
	 * fresh RF/NG scores and 58-feature vector. Useful in the XAI Forensics
	 * Lab to validate decisions after a model retrain or to check whether the
	 * file's behavior changed (e.g. content edited).
	 */
	public function handle_forensics_ml( WP_REST_Request $request ): WP_REST_Response {
		$params = $request->get_json_params();
		$id     = isset( $params['id'] ) ? (int) $params['id'] : 0;
		if ( $id <= 0 ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'id required' ), 400 );
		}

		global $wpdb;
		$row = $wpdb->get_row( $wpdb->prepare(
			"SELECT id, file_path, file_hash, status, rf_score, ng_score FROM {$wpdb->prefix}sids_blocklist WHERE id = %d",
			$id
		) ); // phpcs:ignore
		if ( ! $row ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Blocklist entry not found' ), 404 );
		}

		$ml = Smart_IDS::instance()->get_ml_client();
		if ( ! $ml ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'ML client unavailable' ), 503 );
		}

		// Locate readable copy (live file or .smartids-quarantine shadow).
		$qpath = $row->file_path . '.smartids-quarantine';
		$source_path = file_exists( $qpath ) ? $qpath : $row->file_path;
		if ( ! file_exists( $source_path ) ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'File not available for re-analysis' ), 200 );
		}

		// Decode if quarantined (base64).
		$content = (string) @file_get_contents( $source_path );
		if ( $source_path === $qpath ) {
			$decoded = base64_decode( $content, true );
			if ( false !== $decoded && '' !== $decoded ) {
				$content = $decoded;
			}
		}

		$started = microtime( true );
		$result  = $ml->analyze( $row->file_path, $content );
		$latency_ms = (int) round( ( microtime( true ) - $started ) * 1000 );

		if ( isset( $result['error'] ) ) {
			return new WP_REST_Response( array(
				'status'     => 'error',
				'message'    => $result['error'],
				'latency_ms' => $latency_ms,
			), 200 );
		}

		// Extract canonical fields the Forensics UI expects.
		$class = $result['classification'] ?? array();
		$details = $class['ml_details'] ?? array();
		$rf = (float) ( $result['rf_score'] ?? $details['rf_score'] ?? 0.0 );
		$ng = (float) ( $result['ng_score'] ?? $details['ngram_score'] ?? 0.0 );
		$mean = ( $rf + $ng ) / 2.0;
		$features = $result['features'] ?? array();

		// Persist the refreshed scores so /forensics-detail sees them next time.
		// We keep the original decision label intact (this is a re-evaluation
		// for admin review, not a re-decision).
		$wpdb->update(
			$wpdb->prefix . 'sids_blocklist',
			array( 'rf_score' => $rf, 'ng_score' => $ng ),
			array( 'id' => $id ),
			array( '%f', '%f' ),
			array( '%d' )
		); // phpcs:ignore

		// Log the re-run so the audit trail captures it.
		$wpdb->insert( $wpdb->prefix . 'sids_logs', array(
			'time'       => current_time( 'mysql' ),
			'event_type' => 'ML_REANALYZE',
			'severity'   => 4,
			'details'    => wp_json_encode( array(
				'bl_id'      => $id,
				'file'       => $row->file_path,
				'rf'         => $rf,
				'ng'         => $ng,
				'mean'       => $mean,
				'prev_rf'    => (float) $row->rf_score,
				'prev_ng'    => (float) $row->ng_score,
				'latency_ms' => $latency_ms,
				'source'     => 'admin_reanalyze',
			) ),
			'ip_address' => Smart_IDS_Utils::get_client_ip(),
		) ); // phpcs:ignore

		$notif = Smart_IDS::instance()->get_notifications();
		if ( $notif ) {
			$notif->notify_event(
				'ml_reanalyze',
				(string) $id,
				__( 'ML re-analysis triggered', 'smart-ids' ),
				sprintf( __( "An admin re-ran ML scoring from XAI Forensics.\n\nFile: %s\nNew RF: %.4f  NG: %.4f  Mean: %.4f\nPrevious RF: %.4f  NG: %.4f", 'smart-ids' ), $row->file_path, $rf, $ng, $mean, (float) $row->rf_score, (float) $row->ng_score )
			);
		}

		return new WP_REST_Response( array(
			'status'      => 'ok',
			'rf'          => $rf,
			'ng'          => $ng,
			'mean'        => $mean,
			'prev_rf'     => (float) $row->rf_score,
			'prev_ng'     => (float) $row->ng_score,
			'classification' => $class,
			'features'    => $features,
			'latency_ms'  => $latency_ms,
		), 200 );
	}

	/**
	 * Filesystem browser for the targeted-scan UI. Returns the directories
	 * and PHP files at the given path, with ABSPATH containment to prevent
	 * traversal. Used by the Action Center's "Targeted File Scan" option.
	 */
	public function handle_fs_tree( WP_REST_Request $request ): WP_REST_Response {
		$path = (string) $request->get_param( 'path' );
		if ( '' === $path ) {
			$path = rtrim( ABSPATH, '/' );
		}

		// Normalize + traversal guard. Must resolve to a real path inside ABSPATH.
		$real = realpath( $path );
		$abs  = rtrim( realpath( ABSPATH ) ?: ABSPATH, '/' );
		if ( false === $real || strpos( $real, $abs ) !== 0 ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Path outside ABSPATH' ), 403 );
		}
		if ( ! is_dir( $real ) ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Not a directory' ), 400 );
		}

		$entries = array();
		$it = @scandir( $real );
		if ( false === $it ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Cannot read directory' ), 500 );
		}
		foreach ( $it as $name ) {
			if ( '.' === $name || '..' === $name ) {
				continue;
			}
			$full = $real . '/' . $name;
			if ( is_dir( $full ) ) {
				$entries[] = array( 'name' => $name, 'type' => 'dir', 'path' => $full );
			} else {
				// Only surface PHP-executable files — those are the ones we
				// can meaningfully send through FIM / ML / LLM.
				$ext = strtolower( pathinfo( $name, PATHINFO_EXTENSION ) );
				if ( in_array( $ext, array( 'php', 'phtml', 'phar', 'pht', 'phps', 'php3', 'php4', 'php5', 'php7', 'php8' ), true ) ) {
					$entries[] = array( 'name' => $name, 'type' => 'file', 'path' => $full, 'size' => filesize( $full ) );
				}
			}
		}

		// Sort: directories first, then files, alpha within each.
		usort( $entries, function ( $a, $b ) {
			if ( $a['type'] !== $b['type'] ) {
				return 'dir' === $a['type'] ? -1 : 1;
			}
			return strcasecmp( $a['name'], $b['name'] );
		} );

		// Compute parent if not at ABSPATH root.
		$parent = '';
		if ( $real !== $abs ) {
			$parent = dirname( $real );
		}

		return new WP_REST_Response( array(
			'status'  => 'ok',
			'path'    => $real,
			'parent'  => $parent,
			'abspath' => $abs,
			'entries' => $entries,
		), 200 );
	}

	/**
	 * Open-in-Forensics from the FIM Baseline. Looks for an existing
	 * blocklist row matching this file path; if none exists, creates a
	 * manual_scan row (same shape as Targeted File Scan) so the Forensics
	 * Lab can render its radar / 58-feature view / LLM panel. Returns the
	 * forensics URL the UI redirects to.
	 */
	public function handle_fim_inspect( WP_REST_Request $request ): WP_REST_Response {
		$params = $request->get_json_params();
		$file_path = isset( $params['file_path'] ) ? (string) $params['file_path'] : '';
		if ( '' === $file_path ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'file_path required' ), 400 );
		}
		$real = realpath( $file_path );
		$abs  = rtrim( realpath( ABSPATH ) ?: ABSPATH, '/' );
		if ( false === $real || strpos( $real, $abs ) !== 0 ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Path outside ABSPATH' ), 403 );
		}
		if ( ! is_file( $real ) ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Not a regular file' ), 400 );
		}

		global $wpdb;

		// 1. Existing row? (most-recent for this path.)
		$existing = (int) $wpdb->get_var( $wpdb->prepare(
			"SELECT id FROM {$wpdb->prefix}sids_blocklist WHERE file_path = %s ORDER BY id DESC LIMIT 1",
			$real
		) ); // phpcs:ignore
		if ( $existing ) {
			return new WP_REST_Response( array(
				'status'        => 'ok',
				'bl_id'         => $existing,
				'created'       => false,
				'forensics_url' => add_query_arg( array( 'page' => 'smart-ids-forensics', 'id' => $existing ), admin_url( 'admin.php' ) ),
			), 200 );
		}

		// 2. None exists — synthesize a manual_scan row via a quick ML probe.
		// The full Targeted File Scan would also run LLM (slow); inspect-on-
		// click should be snappy, so we skip LLM here and let the Forensics
		// Lab's "Re-run LLM" button kick that off if the admin wants it.
		$ml = Smart_IDS::instance()->get_ml_client();
		$content = (string) @file_get_contents( $real );
		$hash    = hash( 'sha256', $content );
		$rf = 0.0; $ng = 0.0; $route = 'manual_inspect';
		if ( $ml ) {
			$result = $ml->analyze( $real, $content );
			if ( ! isset( $result['error'] ) ) {
				$class = $result['classification'] ?? array();
				$details = $class['ml_details'] ?? array();
				$rf = (float) ( $result['rf_score'] ?? $details['rf_score'] ?? 0.0 );
				$ng = (float) ( $result['ng_score'] ?? $details['ngram_score'] ?? 0.0 );
				$dec = Smart_IDS_Decision::evaluate( array(
					'rf_score' => $rf, 'ng_score' => $ng,
					'classification' => array( 'checks' => array() ),
				) );
				$route = 'manual_' . $dec['route'];
			}
		}

		$wpdb->insert( $wpdb->prefix . 'sids_blocklist', array(
			'file_path'  => $real,
			'file_hash'  => $hash,
			'status'     => 'manual_scan',
			'rf_score'   => $rf,
			'ng_score'   => $ng,
			'decision'   => $route,
			'ip_address' => Smart_IDS_Utils::get_client_ip(),
		), array( '%s', '%s', '%s', '%f', '%f', '%s', '%s' ) ); // phpcs:ignore
		$bl_id = (int) $wpdb->insert_id;

		$wpdb->insert( $wpdb->prefix . 'sids_logs', array(
			'time'       => current_time( 'mysql' ),
			'event_type' => 'FIM_MANUAL_INSPECT',
			'severity'   => 3,
			'details'    => wp_json_encode( array( 'file' => $real, 'bl_id' => $bl_id, 'rf' => $rf, 'ng' => $ng, 'route' => $route ) ),
			'ip_address' => Smart_IDS_Utils::get_client_ip(),
		) ); // phpcs:ignore

		$notif = Smart_IDS::instance()->get_notifications();
		if ( $notif ) {
			$notif->notify_event(
				'fim_manual_inspect',
				$real,
				__( 'File inspected from FIM Baseline', 'smart-ids' ),
				sprintf( __( "An admin inspected a file from FIM Baseline (quick ML probe, no LLM).\n\n%s\nRF: %.4f  NG: %.4f  Route: %s\n\nForensics: %s", 'smart-ids' ), $real, $rf, $ng, $route, add_query_arg( array( 'page' => 'smart-ids-forensics', 'id' => $bl_id ), admin_url( 'admin.php' ) ) )
			);
		}

		return new WP_REST_Response( array(
			'status'        => 'ok',
			'bl_id'         => $bl_id,
			'created'       => true,
			'forensics_url' => add_query_arg( array( 'page' => 'smart-ids-forensics', 'id' => $bl_id ), admin_url( 'admin.php' ) ),
		), 200 );
	}

	/**
	 * Accept a drifted file: replace the baseline hash with the current
	 * actual hash so future scans no longer flag the file. Used when the
	 * admin has reviewed the change and confirmed it's legitimate (manual
	 * edit, vendor patch, etc.).
	 */
	public function handle_fim_accept( WP_REST_Request $request ): WP_REST_Response {
		$params = $request->get_json_params();
		$file_path = isset( $params['file_path'] ) ? (string) $params['file_path'] : '';
		if ( '' === $file_path ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'file_path required' ), 400 );
		}
		$real = realpath( $file_path );
		$abs  = rtrim( realpath( ABSPATH ) ?: ABSPATH, '/' );
		if ( false === $real || strpos( $real, $abs ) !== 0 ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Path outside ABSPATH' ), 403 );
		}
		if ( ! is_file( $real ) ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Not a regular file' ), 400 );
		}

		$new_hash = hash_file( 'sha256', $real );

		global $wpdb;
		$prev_hash = (string) $wpdb->get_var( $wpdb->prepare(
			"SELECT expected_hash FROM {$wpdb->prefix}sids_fim_hashes WHERE file_path = %s",
			$real
		) ); // phpcs:ignore

		$result = $wpdb->update(
			$wpdb->prefix . 'sids_fim_hashes',
			array( 'expected_hash' => $new_hash, 'last_checked' => current_time( 'mysql' ) ),
			array( 'file_path' => $real ),
			array( '%s', '%s' ),
			array( '%s' )
		); // phpcs:ignore

		if ( false === $result ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Update failed' ), 500 );
		}

		// Audit event so the change is traceable.
		$wpdb->insert( $wpdb->prefix . 'sids_logs', array(
			'time'       => current_time( 'mysql' ),
			'event_type' => 'FIM_ACCEPT',
			'severity'   => 4,
			'details'    => wp_json_encode( array(
				'file'      => $real,
				'prev_hash' => $prev_hash,
				'new_hash'  => $new_hash,
				'admin_id'  => get_current_user_id(),
				'note'      => 'Admin accepted the drift — baseline updated to current file content.',
			) ),
			'ip_address' => Smart_IDS_Utils::get_client_ip(),
		) ); // phpcs:ignore

		$notif = Smart_IDS::instance()->get_notifications();
		if ( $notif ) {
			$notif->notify_event(
				'fim_accept',
				$real,
				__( 'Drifted file accepted as new baseline', 'smart-ids' ),
				sprintf( __( "An admin accepted a drifted file as the new FIM baseline. Future scans will no longer flag it.\n\n%s\n\nPrevious SHA-256: %s\nNew      SHA-256: %s", 'smart-ids' ), $real, $prev_hash, $new_hash )
			);
		}

		return new WP_REST_Response( array(
			'status'    => 'ok',
			'file'      => $real,
			'new_hash'  => $new_hash,
			'prev_hash' => $prev_hash,
		), 200 );
	}

	/**
	 * Block an attacker IP. Inserts/extends a row in sids_ip_blocks with a
	 * 24-hour default lockout (overridable via params.hours). Refuses to
	 * lock private/reserved IPs to prevent self-DOS in dev environments.
	 */
	public function handle_ip_block( WP_REST_Request $request ): WP_REST_Response {
		$params = $request->get_json_params();
		$ip     = isset( $params['ip'] )    ? sanitize_text_field( wp_unslash( $params['ip'] ) ) : '';
		$hours  = isset( $params['hours'] ) ? max( 1, min( 24 * 365, (int) $params['hours'] ) ) : 24;
		$reason = isset( $params['reason'] ) ? sanitize_text_field( wp_unslash( $params['reason'] ) ) : 'manual_admin_block';

		if ( '' === $ip || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Valid ip required' ), 400 );
		}
		if ( Smart_IDS_Utils::is_private_ip( $ip ) ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Refusing to block private/reserved IP — would lock you out of dev' ), 422 );
		}

		global $wpdb;
		$table = $wpdb->prefix . 'sids_ip_blocks';
		$until = gmdate( 'Y-m-d H:i:s', time() + ( $hours * 3600 ) );
		// Upsert: extend lockout if the IP is already blocked.
		$existing = $wpdb->get_row( $wpdb->prepare( "SELECT id, lockout_time FROM {$table} WHERE ip_address = %s", $ip ) ); // phpcs:ignore
		if ( $existing ) {
			$wpdb->update(
				$table,
				array( 'lockout_time' => $until, 'failed_attempts' => 999 ),
				array( 'id' => (int) $existing->id ),
				array( '%s', '%d' ),
				array( '%d' )
			); // phpcs:ignore
		} else {
			$wpdb->insert( $table, array(
				'ip_address'      => $ip,
				'failed_attempts' => 999,
				'lockout_time'    => $until,
			), array( '%s', '%d', '%s' ) ); // phpcs:ignore
		}

		// Audit log + attack log so it surfaces in the Threats tab.
		$wpdb->insert( $wpdb->prefix . 'sids_logs', array(
			'time'       => current_time( 'mysql' ),
			'event_type' => 'IP_MANUAL_BLOCK',
			'severity'   => 7,
			'details'    => wp_json_encode( array(
				'ip'       => $ip,
				'until'    => $until,
				'hours'    => $hours,
				'reason'   => $reason,
				'admin_id' => get_current_user_id(),
			) ),
			'ip_address' => $ip,
		) ); // phpcs:ignore

		$notif = Smart_IDS::instance()->get_notifications();
		if ( $notif ) {
			$notif->notify_event(
				'ip_manual_block',
				$ip,
				__( 'IP manually blocked', 'smart-ids' ),
				sprintf( __( "An admin manually blocked an IP from the dashboard.\n\nIP: %s\nDuration: %d hours (until %s)\nReason: %s", 'smart-ids' ), $ip, $hours, $until, $reason )
			);
		}

		return new WP_REST_Response( array(
			'status' => 'ok',
			'ip'     => $ip,
			'until'  => $until,
			'hours'  => $hours,
		), 200 );
	}

	/**
	 * Release an IP from the brute-force jail. Removes the row from
	 * sids_ip_blocks so the IP can hit the site again. Logs an audit event.
	 */
	public function handle_ip_unblock( WP_REST_Request $request ): WP_REST_Response {
		$params = $request->get_json_params();
		$ip     = isset( $params['ip'] ) ? sanitize_text_field( wp_unslash( $params['ip'] ) ) : '';
		if ( '' === $ip || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Valid ip required' ), 400 );
		}

		global $wpdb;
		$table = $wpdb->prefix . 'sids_ip_blocks';
		$existed = $wpdb->get_row( $wpdb->prepare( "SELECT failed_attempts, lockout_time FROM {$table} WHERE ip_address = %s", $ip ) ); // phpcs:ignore
		$deleted = $wpdb->delete( $table, array( 'ip_address' => $ip ), array( '%s' ) ); // phpcs:ignore

		$wpdb->insert( $wpdb->prefix . 'sids_logs', array(
			'time'       => current_time( 'mysql' ),
			'event_type' => 'IP_MANUAL_UNBLOCK',
			'severity'   => 4,
			'details'    => wp_json_encode( array(
				'ip'              => $ip,
				'admin_id'        => get_current_user_id(),
				'prev_attempts'   => $existed ? (int) $existed->failed_attempts : 0,
				'prev_lockout'    => $existed->lockout_time ?? '',
				'row_existed'     => $existed ? true : false,
			) ),
			'ip_address' => $ip,
		) ); // phpcs:ignore

		$notif = Smart_IDS::instance()->get_notifications();
		if ( $notif ) {
			$notif->notify_event(
				'ip_manual_unblock',
				$ip,
				__( 'IP released from jail', 'smart-ids' ),
				sprintf( __( "An admin released an IP from the brute-force jail via the dashboard.\n\nIP: %s\nIt can now reach the site again.", 'smart-ids' ), $ip )
			);
		}

		return new WP_REST_Response( array(
			'status'   => 'ok',
			'ip'       => $ip,
			'deleted'  => (int) $deleted,
		), 200 );
	}

	/**
	 * Render a file path for display. Strips the ABSPATH prefix so admin UI
	 * shows `wp-content/plugins/foo/bar.php` instead of the full server path.
	 */
	private function display_path( string $path ): string {
		if ( '' === $path ) {
			return '';
		}
		$abs = rtrim( ABSPATH, '/' );
		if ( 0 === strpos( $path, $abs . '/' ) ) {
			return substr( $path, strlen( $abs ) + 1 );
		}
		return $path;
	}

	private function describe_route( string $decision, float $rf, float $ng ): string {
		if ( false !== strpos( $decision, 'chain' ) ) {
			return 'Chain detector matched a hand-tuned regex pattern that is malicious in virtually all contexts.';
		}
		if ( false !== strpos( $decision, 'strong_agree' ) ) {
			return 'Both Random Forest and N-gram models scored ≥ 0.85 — strong independent agreement.';
		}
		if ( false !== strpos( $decision, 'close_confidence' ) ) {
			return sprintf( 'mean(RF, NG) ≥ 0.85 with a small gap of %.2f — high-confidence block.', abs( $rf - $ng ) );
		}
		if ( false !== strpos( $decision, 'gray_zone' ) ) {
			return 'Scores fell in the gray zone (mean ≥ 0.60 but no strong-block condition). LLM consulted as tiebreaker.';
		}
		if ( false !== strpos( $decision, 'llm_benign' ) ) {
			return 'Initial ML scores triggered quarantine; LLM independently judged the file benign and released it.';
		}
		if ( false !== strpos( $decision, 'llm_malicious' ) ) {
			return 'Initial ML scores triggered quarantine; LLM confirmed malicious and the file was deleted.';
		}
		if ( false !== strpos( $decision, 'below_threshold' ) ) {
			return 'mean(RF, NG) < 0.60 — file passed and verdict cached as benign.';
		}
		return $decision;
	}

	public function handle_scan_status( WP_REST_Request $request ): WP_REST_Response {
		if ( ! class_exists( 'Smart_IDS_Scan_Status' ) ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Scan status not available' ), 503 );
		}
		$type = isset( $request['type'] ) ? sanitize_key( (string) $request['type'] ) : '';
		if ( '' === $type ) {
			// Return all known scan types in a single payload.
			$types = array( 'fim_scan', 'active_defense', 'immutability', 'full_sweep', 'targeted_scan' );
			$out   = array();
			foreach ( $types as $t ) {
				$row = Smart_IDS_Scan_Status::get( $t );
				$out[ $t ] = $row ?: null;
			}
			return new WP_REST_Response( array( 'all' => $out ), 200 );
		}
		$row = Smart_IDS_Scan_Status::get( $type );
		return new WP_REST_Response( $row ?: array( 'state' => 'idle' ), 200 );
	}

	public function handle_layer0_status( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;
		$data_dir = WP_CONTENT_DIR . '/smart-ids-data';
		$htaccess = ABSPATH . '.htaccess';
		$user_ini = ABSPATH . '.user.ini';
		$ht_text  = file_exists( $htaccess ) ? (string) @file_get_contents( $htaccess ) : '';

		$deployment = array(
			'prepend'     => file_exists( $data_dir . '/smart-ids-prepend.php' ),
			'config'      => file_exists( $data_dir . '/smart-ids-config.php' ),
			'htaccess'    => false !== strpos( $ht_text, 'auto_prepend_file' ),
			'user_ini'    => file_exists( $user_ini ),
			'blocklist'   => file_exists( $data_dir . '/blocklist.json' ),
			'verdict'     => file_exists( $data_dir . '/verdict_cache.json' ),
			'fim_paths'   => file_exists( $data_dir . '/fim_paths.json' ),
			'data_dir_ok' => is_dir( $data_dir ) && file_exists( $data_dir . '/.htaccess' ),
		);

		// Hold queue: latest 20 pending_scans rows that came from layer0.
		$queue = $wpdb->get_results( "SELECT id, file_path, file_hash, request_ip, request_uri, score, route, rf_score, ng_score, status, created_at
			FROM {$wpdb->prefix}sids_pending_scans
			ORDER BY created_at DESC LIMIT 20" ); // phpcs:ignore

		// Score histogram: 24h buckets.
		$since = gmdate( 'Y-m-d H:i:s', strtotime( '-24 hours' ) );
		$bucket_rows = $wpdb->get_results( $wpdb->prepare(
			"SELECT
				SUM(CASE WHEN score = 0 THEN 1 ELSE 0 END) AS b0,
				SUM(CASE WHEN score BETWEEN 1 AND 29 THEN 1 ELSE 0 END) AS b1_29,
				SUM(CASE WHEN score BETWEEN 30 AND 49 THEN 1 ELSE 0 END) AS b30_49,
				SUM(CASE WHEN score >= 50 THEN 1 ELSE 0 END) AS b50_plus
			   FROM {$wpdb->prefix}sids_pending_scans
			  WHERE created_at >= %s",
			$since
		) ); // phpcs:ignore
		$bucket = isset( $bucket_rows[0] ) ? $bucket_rows[0] : (object) array( 'b0' => 0, 'b1_29' => 0, 'b30_49' => 0, 'b50_plus' => 0 );

		return new WP_REST_Response( array(
			'deployment' => $deployment,
			'queue'      => $queue,
			'histogram'  => array(
				'b0'       => (int) $bucket->b0,
				'b1_29'    => (int) $bucket->b1_29,
				'b30_49'   => (int) $bucket->b30_49,
				'b50_plus' => (int) $bucket->b50_plus,
			),
		), 200 );
	}

	public function handle_traps_status( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;

		$uuid = (string) get_option( 'smart_ids_honeytoken_uuid', '' );
		$honey_path = '' !== $uuid ? ABSPATH . $uuid . '-backup.sql.php' : '';
		$honey = array(
			'uuid'        => $uuid,
			'filename'    => '' !== $uuid ? $uuid . '-backup.sql.php' : '',
			'armed'       => '' !== $honey_path && file_exists( $honey_path ),
			'last_hit'    => $wpdb->get_var( "SELECT MAX(time) FROM {$wpdb->prefix}sids_attack_log WHERE attack_type = 'HONEYTOKEN_TRIGGERED'" ),
			'hit_count'   => (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}sids_attack_log WHERE attack_type = 'HONEYTOKEN_TRIGGERED'" ),
		);

		$canary = array();
		foreach ( array( 'wp-config-backup.php', '.env.bak' ) as $name ) {
			$path = ABSPATH . $name;
			$canary[] = array(
				'name'     => $name,
				'present'  => file_exists( $path ),
				'mtime'    => file_exists( $path ) ? gmdate( 'Y-m-d H:i:s', filemtime( $path ) ) : null,
				'size'     => file_exists( $path ) ? filesize( $path ) : 0,
			);
		}

		return new WP_REST_Response( array(
			'honey_token' => $honey,
			'canary'      => $canary,
		), 200 );
	}

	public function handle_fim_baseline( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;
		$limit  = isset( $request['limit'] )  ? min( 500, max( 1, (int) $request['limit'] ) )  : 100;
		$offset = isset( $request['offset'] ) ? max( 0, (int) $request['offset'] ) : 0;
		$search = isset( $request['search'] ) ? sanitize_text_field( (string) $request['search'] ) : '';

		// Build the drift map first (one bounded query for events). This lets
		// us float problem rows to the top of the result set instead of
		// burying them under whichever 100 files were last_checked most
		// recently. Without this, a heavily-touched site could leave all 63
		// mismatched files past the first page.
		// Cap at 5 000 latest drift events to keep memory bounded. The dedup
		// loop below only keeps the FIRST seen entry per path (ORDER BY id
		// DESC = newest first), so loading every historical event is pure
		// waste. On a busy site with ≥50 000 events in 7 days, loading all of
		// them blew past WP_MEMORY_LIMIT (256 M) and broke the endpoint with
		// a critical error. 5 000 newest events comfortably covers every
		// unique path that's been touched in the last week.
		$drift_events = $wpdb->get_results(
			"SELECT event_type, details, time
			   FROM {$wpdb->prefix}sids_logs
			  WHERE event_type IN ('FIM_CHECK_A_MISMATCH','FIM_CHECK_A_OLDER_VERSION','FIM_CHECK_B_DRIFT','FIM_CHECK_B_NEW_BLOCKED','FIM_NONCODE_DRIFT','PROTECTED_FILE_DRIFT','FIM_NEW_FILE')
			    AND time >= DATE_SUB(NOW(), INTERVAL 7 DAY)
			  ORDER BY id DESC
			  LIMIT 5000"
		); // phpcs:ignore
		$status_by_path = array();
		$map = array(
			'FIM_CHECK_A_MISMATCH'      => array( 'code' => 'core_mismatch',     'severity' => 'severe', 'label' => 'WP CORE MISMATCH', 'rank' => 3 ),
			'FIM_CHECK_A_OLDER_VERSION' => array( 'code' => 'outdated',          'severity' => 'warn',   'label' => 'OUTDATED CORE',    'rank' => 2 ),
			'FIM_CHECK_B_DRIFT'         => array( 'code' => 'drift',             'severity' => 'severe', 'label' => 'MODIFIED',         'rank' => 3 ),
			// New PHP file that ML blocked on arrival. The path has NO row in
			// sids_fim_hashes (we never baseline malicious content), so the
			// merge step below synthesizes a virtual row for it.
			'FIM_CHECK_B_NEW_BLOCKED'   => array( 'code' => 'new_blocked',       'severity' => 'severe', 'label' => 'NEW · BLOCKED',    'rank' => 3 ),
			'FIM_NONCODE_DRIFT'         => array( 'code' => 'noncode_drift',     'severity' => 'warn',   'label' => 'NON-PHP DRIFT',    'rank' => 2 ),
			'PROTECTED_FILE_DRIFT'      => array( 'code' => 'protected',         'severity' => 'severe', 'label' => 'PROTECTED DRIFT',  'rank' => 3 ),
			'FIM_NEW_FILE'              => array( 'code' => 'new_file',          'severity' => 'warn',   'label' => 'NEW · ADDED',      'rank' => 2 ),
		);
		foreach ( $drift_events as $ev ) {
			$d = json_decode( (string) $ev->details, true );
			if ( ! is_array( $d ) || empty( $d['file'] ) ) { continue; }
			$path = (string) $d['file'];
			if ( isset( $status_by_path[ $path ] ) ) { continue; }
			$info = $map[ $ev->event_type ] ?? array( 'code' => 'unknown', 'severity' => 'warn', 'label' => $ev->event_type, 'rank' => 2 );
			$info['time'] = (string) $ev->time;
			$status_by_path[ $path ] = $info;
		}

		// Durable Check-A drift overlay. The per-scan event log is now
		// de-duplicated (an outdated/mismatched core file is logged once per
		// state-change, not every scan) and the admin can purge those rows, so
		// the 7-day event query above can miss core files that are STILL in
		// drift. The FIM scan records every currently-drifting Check-A file in
		// this option (rebuilt each scan) — the authoritative live snapshot. A
		// real event, if present, wins (at least as fresh). Legacy scalar
		// entries (hash only) fall back to OUTDATED CORE until the next scan
		// rewrites them with the precise code.
		$checka_state = get_option( 'smart_ids_fim_checka_state', array() );
		if ( is_array( $checka_state ) ) {
			foreach ( $checka_state as $cpath => $cinfo ) {
				if ( isset( $status_by_path[ $cpath ] ) ) {
					continue;
				}
				$ccode = is_array( $cinfo ) ? ( $cinfo['code'] ?? 'outdated' ) : 'outdated';
				$status_by_path[ $cpath ] = array(
					'code'     => $ccode,
					'severity' => 'core_mismatch' === $ccode ? 'severe' : 'warn',
					'label'    => is_array( $cinfo ) ? (string) ( $cinfo['label'] ?? 'OUTDATED CORE' ) : 'OUTDATED CORE',
					'rank'     => 'core_mismatch' === $ccode ? 3 : 2,
					'time'     => Smart_IDS_Utils::display_time( is_array( $cinfo ) ? (string) ( $cinfo['time'] ?? '' ) : '', 'wp' ),
				);
			}
		}

		// Live recheck: the drift map above is built from 7 days of sids_logs
		// events, so a file flagged once stays flagged for a week even after
		// it's been reverted, re-baselined, or auto-cleared by a later scan
		// (Check B overwrites expected_hash on drift, which silently
		// re-baselines the modified content). For every path still in the map,
		// compute the current sha256 and compare against sids_fim_hashes.
		//
		// When actual == expected_hash now, two situations:
		//   • Path was reverted to its original content → really CLEAN.
		//   • Path was modified but the modification was accepted into the
		//     baseline (ML cleared it, or admin pressed Accept).
		// In both cases the file is no longer in drift, but the SECOND case
		// is information the admin wants to see ("this file changed recently
		// and the system accepted it"). We surface it with a dedicated
		// `recently_modified_clean` status — green pill, low rank, but still
		// visible in the table. Without this, benign modifications disappear
		// from the FIM view as if they never happened.
		// IMPORTANT: only demote events whose comparison is against the LOCAL
		// baseline (sids_fim_hashes.expected_hash). Check A events compare
		// the file against api.wordpress.org canonical checksums (md5), which
		// is a different baseline entirely — a sha256 match against the
		// LOCAL baseline doesn't tell us anything about whether the file
		// still matches canonical WordPress. If we demote Check A events on
		// local-sha256 match, real WP CORE MISMATCH and OUTDATED CORE
		// findings get silently turned into green RECENT EDIT · CLEARED rows.
		$local_baseline_codes = array( 'drift', 'noncode_drift', 'protected' );
		if ( ! empty( $status_by_path ) ) {
			$flagged_paths   = array_keys( $status_by_path );
			$ph              = implode( ',', array_fill( 0, count( $flagged_paths ), '%s' ) );
			$baseline_rows   = $wpdb->get_results( $wpdb->prepare(
				"SELECT file_path, expected_hash FROM {$wpdb->prefix}sids_fim_hashes WHERE file_path IN ({$ph})",
				$flagged_paths
			), OBJECT_K ); // phpcs:ignore
			foreach ( $flagged_paths as $fp ) {
				// Skip paths whose status came from a Check A (canonical-WP)
				// event — those can't be demoted by a local sha256 match.
				$current_code = $status_by_path[ $fp ]['code'] ?? '';
				if ( ! in_array( $current_code, $local_baseline_codes, true ) ) {
					continue;
				}
				if ( ! file_exists( $fp ) || ! is_readable( $fp ) ) {
					continue;
				}
				$baseline = $baseline_rows[ $fp ] ?? null;
				if ( ! $baseline || empty( $baseline->expected_hash ) ) {
					continue;
				}
				$actual = @hash_file( 'sha256', $fp );
				if ( $actual && $actual === $baseline->expected_hash ) {
					// Keep the row visible but downgrade to "accepted modification".
					$status_by_path[ $fp ] = array(
						'code'     => 'recently_modified_clean',
						'severity' => 'good',
						'label'    => 'RECENT EDIT · CLEARED',
						'rank'     => 1, // visible but ranks below real drift
						'time'     => Smart_IDS_Utils::display_time( (string) ( $status_by_path[ $fp ]['time'] ?? '' ), 'wp' ),
					);
				}
			}
		}

		// WHERE clause for search filter (applied to both queries below).
		$search_clause = '';
		$search_param = '%' . $wpdb->esc_like( $search ) . '%';
		if ( '' !== $search ) {
			$search_clause = 'AND file_path LIKE %s';
		}

		$total = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}sids_fim_hashes" );

		// Two-phase fetch: first the mismatched rows (capped at the path list
		// we have), then fill the remaining limit with the most-recent clean
		// rows. Drift rows take precedence — they're what the admin needs to
		// see immediately. Clean rows are paginated normally by last_checked.
		$drift_rows = array();
		$found_paths = array();
		if ( ! empty( $status_by_path ) ) {
			$paths = array_keys( $status_by_path );
			$placeholders = implode( ',', array_fill( 0, count( $paths ), '%s' ) );
			$args = array_merge( $paths, $search ? array( $search_param ) : array() );
			$drift_rows = $wpdb->get_results( $wpdb->prepare(
				"SELECT id, file_path, expected_hash, last_checked
				   FROM {$wpdb->prefix}sids_fim_hashes
				  WHERE file_path IN ({$placeholders}) {$search_clause}
				  ORDER BY last_checked DESC",
				$args
			) ); // phpcs:ignore
			foreach ( $drift_rows as $r ) { $found_paths[ $r->file_path ] = true; }
		}

		// Synthetic rows: paths flagged by `FIM_CHECK_B_NEW_BLOCKED` have NO
		// entry in sids_fim_hashes (we deliberately never baseline malicious
		// content). Build a virtual row from the blocklist so the admin can
		// see them in the FIM table alongside drift on baselined files.
		$blocklist_table = $wpdb->prefix . 'sids_blocklist';
		foreach ( $status_by_path as $fp => $st ) {
			if ( isset( $found_paths[ $fp ] ) ) { continue; }
			if ( '' !== $search && false === strpos( $fp, $search ) ) { continue; }
			$bl = $wpdb->get_row( $wpdb->prepare(
				"SELECT id, file_hash, status, decision, created_at
				   FROM {$blocklist_table}
				  WHERE file_path = %s
				  ORDER BY id DESC LIMIT 1",
				$fp
			) ); // phpcs:ignore
			$synthetic = new stdClass();
			$synthetic->id            = 0;
			$synthetic->file_path     = $fp;
			$synthetic->expected_hash = $bl ? (string) $bl->file_hash : '(no baseline)';
			$synthetic->last_checked  = $bl ? (string) $bl->created_at : ( $st['time'] ?? '' );
			$drift_rows[] = $synthetic;
			$found_paths[ $fp ] = true;
		}

		// Clean rows — fill up to limit, skipping any path we already returned
		// in drift_rows. Apply LIMIT/OFFSET relative to the clean set.
		$exclude_clause = '';
		$exclude_args = array();
		if ( ! empty( $status_by_path ) ) {
			$paths = array_keys( $status_by_path );
			$exclude_placeholders = implode( ',', array_fill( 0, count( $paths ), '%s' ) );
			$exclude_clause = "AND file_path NOT IN ({$exclude_placeholders})";
			$exclude_args = $paths;
		}
		$clean_limit = max( 0, $limit - count( $drift_rows ) );
		$clean_args = array_merge(
			$exclude_args,
			$search ? array( $search_param ) : array(),
			array( $clean_limit, $offset )
		);
		$clean_rows = array();
		if ( $clean_limit > 0 ) {
			$clean_rows = $wpdb->get_results( $wpdb->prepare(
				"SELECT id, file_path, expected_hash, last_checked
				   FROM {$wpdb->prefix}sids_fim_hashes
				  WHERE 1=1 {$exclude_clause} {$search_clause}
				  ORDER BY last_checked DESC
				  LIMIT %d OFFSET %d",
				$clean_args
			) ); // phpcs:ignore
		}

		// Merge — drift first (most critical at top), then clean.
		$rows = array_merge( $drift_rows, $clean_rows );

		// Attach drift metadata to each row.
		foreach ( $rows as $r ) {
			// Actual on-disk last-modified time (filemtime), distinct from
			// last_checked (when FIM last hashed it). Empty string if the file
			// is gone (e.g. a quarantined NEW·BLOCKED synthetic row).
			$mtime = ( '' !== (string) $r->file_path && @file_exists( $r->file_path ) )
				? @filemtime( $r->file_path ) : false;
			$r->last_modified = $mtime ? gmdate( 'Y-m-d H:i:s', $mtime ) : '';
			$st = $status_by_path[ $r->file_path ] ?? null;
			if ( $st ) {
				$r->drift_code     = $st['code'];
				$r->drift_severity = $st['severity'];
				$r->drift_label    = $st['label'];
				$r->drift_time     = $st['time'];
				$r->drift_rank     = (int) $st['rank'];
			} else {
				$r->drift_code     = 'clean';
				$r->drift_severity = 'good';
				$r->drift_label    = 'CLEAN';
				$r->drift_time     = '';
				$r->drift_rank     = 0;
			}
		}

		// Count REAL drift only (exclude the recently-modified-but-accepted
		// rows — those are informational, not drift). The UI label says
		// "N files with drift" so it must reflect actionable drift, not
		// every row we decided to keep visible.
		$mismatched = 0;
		$recently_modified_clean = 0;
		foreach ( $status_by_path as $st ) {
			if ( ( $st['code'] ?? '' ) === 'recently_modified_clean' ) {
				$recently_modified_clean++;
			} else {
				$mismatched++;
			}
		}

		return new WP_REST_Response( array(
			'rows'                    => $rows,
			'total'                   => $total,
			'mismatched'              => $mismatched,
			'recently_modified_clean' => $recently_modified_clean,
			'limit'                   => $limit,
			'offset'                  => $offset,
		), 200 );
	}

	public function handle_brute_force_jail( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;
		$rows = $wpdb->get_results( "SELECT id, ip_address, failed_attempts, lockout_time, reason
			FROM {$wpdb->prefix}sids_ip_blocks
			ORDER BY (lockout_time > UTC_TIMESTAMP()) DESC, lockout_time DESC
			LIMIT 100" ); // phpcs:ignore
		$now = time();
		$out = array();
		foreach ( $rows as $r ) {
			$is_active = $r->lockout_time && strtotime( $r->lockout_time . ' UTC' ) > $now;
			$out[] = array(
				'id'              => (int) $r->id,
				'ip'              => $r->ip_address,
				'failed_attempts' => (int) $r->failed_attempts,
				'lockout_time'    => $r->lockout_time,
				'reason'          => $r->reason,
				'active'          => $is_active,
				'ttl_seconds'     => $is_active ? strtotime( $r->lockout_time . ' UTC' ) - $now : 0,
			);
		}
		return new WP_REST_Response( array( 'rows' => $out ), 200 );
	}

	public function handle_xai_lab( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;
		$limit = isset( $request['limit'] ) ? min( 100, max( 1, (int) $request['limit'] ) ) : 25;
		$rows = $wpdb->get_results( $wpdb->prepare(
			"SELECT id, file_path, file_hash, status, rf_score, ng_score, decision, ip_address, created_at
			   FROM {$wpdb->prefix}sids_blocklist
			  ORDER BY created_at DESC LIMIT %d",
			$limit
		) ); // phpcs:ignore
		$out = array();
		foreach ( $rows as $r ) {
			$rf = (float) $r->rf_score;
			$ng = (float) $r->ng_score;
			$out[] = array(
				'id'            => (int) $r->id,
				'file'          => $r->file_path,
				'basename'      => basename( $r->file_path ),
				'hash_short'    => substr( $r->file_hash, 0, 12 ),
				'status'        => $r->status,
				'rf'            => $rf,
				'ng'            => $ng,
				'mean'          => ( $rf + $ng ) / 2.0,
				'max'           => max( $rf, $ng ),  // kept for backward compat
				'decision'      => $r->decision,
				'ip'            => $r->ip_address,
				'created_at'    => Smart_IDS_Utils::display_time( (string) $r->created_at, 'wp' ),
				'forensics_url' => add_query_arg( array( 'page' => 'smart-ids-forensics', 'id' => (int) $r->id ), admin_url( 'admin.php' ) ),
			);
		}
		return new WP_REST_Response( array( 'rows' => $out ), 200 );
	}

	public function handle_test_ml( WP_REST_Request $request ): WP_REST_Response {
		$url = get_option( 'smart_ids_ml_api_url', 'http://smart-ids-ml-engine:5000/analyze' );
		$key = get_option( 'smart_ids_ml_api_key', '' );
		$health_url = preg_replace( '#/analyze$#', '/health', $url );

		$started = microtime( true );
		$response = wp_remote_get( $health_url, array(
			'timeout' => 5,
			'headers' => array( 'X-Smart-IDS-Key' => $key ),
		) );
		$latency_ms = (int) round( ( microtime( true ) - $started ) * 1000 );

		if ( is_wp_error( $response ) ) {
			return new WP_REST_Response( array(
				'ok'         => false,
				'latency_ms' => $latency_ms,
				'message'    => $response->get_error_message(),
			), 200 );
		}
		$code = wp_remote_retrieve_response_code( $response );
		$body = json_decode( wp_remote_retrieve_body( $response ), true );
		return new WP_REST_Response( array(
			'ok'         => 200 === $code,
			'latency_ms' => $latency_ms,
			'http_code'  => $code,
			'detail'     => is_array( $body ) ? $body : array(),
			'message'    => 200 === $code ? 'reachable' : 'non-200 response',
		), 200 );
	}

	public function handle_test_llm( WP_REST_Request $request ): WP_REST_Response {
		$llm = Smart_IDS::instance()->get_llm_client();
		if ( ! $llm ) {
			return new WP_REST_Response( array( 'ok' => false, 'message' => 'LLM client not loaded' ), 200 );
		}
		if ( ! $llm->is_enabled() ) {
			return new WP_REST_Response( array( 'ok' => false, 'message' => 'LLM is disabled in settings' ), 200 );
		}

		// Use a real verify() call against a known-benign tiny snippet.
		$tmp = wp_tempnam( 'smart-ids-llm-test' );
		file_put_contents( $tmp, "<?php\necho 'Hello, world!';\n" );

		$started = microtime( true );
		$result  = $llm->verify( $tmp );
		$latency_ms = (int) round( ( microtime( true ) - $started ) * 1000 );
		@unlink( $tmp );

		$verdict = isset( $result['verdict'] ) ? (string) $result['verdict'] : 'uncertain';
		$reason  = isset( $result['reason'] ) ? (string) $result['reason'] : '';
		$ok      = in_array( $verdict, array( 'benign', 'suspicious', 'malicious' ), true );

		return new WP_REST_Response( array(
			'ok'         => $ok,
			'verdict'    => $verdict,
			'reason'     => $reason,
			'latency_ms' => $latency_ms,
			'provider'   => $llm->get_provider(),
			'model'      => $llm->get_model(),
			'message'    => $ok ? sprintf( 'LLM returned "%s" in %dms', $verdict, $latency_ms ) : ( $reason ?: 'LLM failed to respond' ),
		), 200 );
	}

	public function handle_infrastructure_status( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;
		$data_dir   = WP_CONTENT_DIR . '/smart-ids-data';
		$htaccess   = ABSPATH . '.htaccess';
		$user_ini   = ABSPATH . '.user.ini';
		$probes     = array();

		// 1. Data dir writable
		$probes[] = $this->probe(
			'data_dir',
			'wp-content/smart-ids-data/ writable',
			is_dir( $data_dir ) && is_writable( $data_dir ),
			null,
			sprintf( 'mkdir -p %s && chmod 750 %s', $data_dir, $data_dir )
		);

		// 2. Data dir blocked at HTTP
		$probes[] = $this->probe(
			'data_dir_htaccess',
			'Data dir HTTP-blocked (.htaccess Deny)',
			file_exists( $data_dir . '/.htaccess' ),
			null,
			'Re-deploy Layer 0 to write the .htaccess Deny file.'
		);

		// 3. .htaccess auto_prepend_file directive
		$ht_content = file_exists( $htaccess ) ? (string) @file_get_contents( $htaccess ) : '';
		$probes[] = $this->probe(
			'htaccess_prepend',
			'.htaccess contains auto_prepend_file',
			file_exists( $htaccess ) && false !== strpos( $ht_content, 'auto_prepend_file' ),
			file_exists( $htaccess ) ? null : 'warn',
			'Re-deploy Layer 0 or add manually: php_value auto_prepend_file ' . $data_dir . '/smart-ids-prepend.php'
		);

		// 4. .user.ini fallback
		$probes[] = $this->probe(
			'user_ini',
			'.user.ini fallback present',
			file_exists( $user_ini ),
			file_exists( $user_ini ) ? null : 'warn',
			'Re-deploy Layer 0 — only required on PHP-FPM hosts without .htaccess.'
		);

		// 5. Prepend file deployed
		$probes[] = $this->probe(
			'prepend_deployed',
			'smart-ids-prepend.php deployed',
			file_exists( $data_dir . '/smart-ids-prepend.php' ),
			null,
			'Re-deploy Layer 0 from Maintenance.'
		);

		// 6. Config flat files
		foreach ( array(
			'smart-ids-config.php' => 'Layer 0 config',
			'blocklist.json'       => 'blocklist.json',
			'verdict_cache.json'   => 'verdict_cache.json',
			'fim_paths.json'       => 'fim_paths.json',
		) as $name => $label ) {
			$probes[] = $this->probe(
				'flat_' . str_replace( array( '.', '-' ), '_', $name ),
				$label . ' present',
				file_exists( $data_dir . '/' . $name ),
				null,
				'Re-deploy Layer 0 / run a FIM scan to regenerate.'
			);
		}

		// 7. ML engine reachable
		$ml = Smart_IDS::instance()->get_ml_client();
		$ml_ok = $ml && $ml->is_healthy();
		$probes[] = $this->probe(
			'ml_engine',
			'ML engine reachable',
			$ml_ok,
			null,
			'Check Settings → ML Engine URL/Key. ML host must accept the configured X-Smart-IDS-Key.'
		);

		// 8. WP core whitelist on ML engine
		$wl_built = null;
		if ( $ml_ok ) {
			$url = preg_replace( '#/analyze$#', '/health', get_option( 'smart_ids_ml_api_url', '' ) );
			$response = wp_remote_get( $url, array( 'timeout' => 3, 'headers' => array( 'X-Smart-IDS-Key' => get_option( 'smart_ids_ml_api_key', '' ) ) ) );
			if ( ! is_wp_error( $response ) ) {
				$body = json_decode( wp_remote_retrieve_body( $response ), true );
				$wl_built = ! empty( $body['whitelist_size'] ) || ! empty( $body['whitelist_loaded'] );
			}
		}
		$probes[] = $this->probe(
			'whitelist',
			'WP core whitelist built',
			$ml_ok && ( $wl_built !== false ),
			$ml_ok ? null : 'warn',
			'Set SMART_IDS_API_KEY on the ML host and let it bootstrap; or POST /whitelist/build.'
		);

		// 9. LLM configured
		$llm    = Smart_IDS::instance()->get_llm_client();
		$llm_on = $llm && $llm->is_enabled();
		$llm_key = $llm && '' !== $llm->get_decrypted_api_key();
		$probes[] = $this->probe(
			'llm_config',
			'LLM configured',
			$llm_on && $llm_key,
			$llm_on ? null : 'warn',
			'Settings → LLM: enable, pick a provider, paste an API key.'
		);

		// 10. Sudoers entry for iptables (Linux only, best-effort)
		$sudo_ok = false;
		$sudo_state = 'warn';
		if ( 'Linux' === PHP_OS_FAMILY && function_exists( 'shell_exec' ) ) {
			$check = trim( (string) @shell_exec( 'sudo -n iptables -L -n 2>&1' ) );
			$sudo_ok = '' !== $check && false === stripos( $check, 'sudo:' ) && false === stripos( $check, 'password' );
		}
		$probes[] = $this->probe(
			'sudoers_iptables',
			'iptables reachable via sudo (Layer B)',
			$sudo_ok,
			$sudo_ok ? null : 'warn',
			'Add to /etc/sudoers.d/smart-ids: www-data ALL=(root) NOPASSWD: /sbin/iptables'
		);

		// 11. Magika CLI configured
		$magika_bin = (string) get_option( 'smart_ids_magika_bin', '' );
		$magika_ok  = '' !== $magika_bin && is_executable( $magika_bin );
		$probes[] = $this->probe(
			'magika',
			'Magika CLI configured',
			$magika_ok,
			'' === $magika_bin ? 'warn' : null,
			'Install Magika (pip install magika) and set Settings → Advanced → Magika CLI Path. Without it, uploads fall back to a MIME allowlist.'
		);

		// 12. FIM scan recency.
		// Primary signal: smart_ids_fim_last_run option, written by run_full_scan_inner()
		// at scan completion. Per-file last_checked is unreliable because on a stable
		// site no individual file is touched after the initial baseline.
		// Fallback to per-file MAX(last_checked) for installs that haven't run a v1.2+
		// scan yet (the option wouldn't exist).
		$cron_mode  = get_option( 'smart_ids_fim_cron_mode', 'system_cron' );
		$last_run   = (string) get_option( 'smart_ids_fim_last_run', '' );
		$source     = 'option';
		if ( '' === $last_run ) {
			$last_run = (string) $wpdb->get_var( "SELECT MAX(last_checked) FROM {$wpdb->prefix}sids_fim_hashes" ); // phpcs:ignore
			$source   = 'fallback (per-file last_checked)';
		}
		$fim_ok = $last_run && ( time() - strtotime( $last_run . ' UTC' ) ) < 600;
		$probes[] = $this->probe(
			'fim_cron',
			'FIM scan ran in last 10 min (' . $cron_mode . ')',
			(bool) $fim_ok,
			$last_run ? null : 'warn',
			'system_cron' === $cron_mode
				? ( class_exists( 'Smart_IDS_FIM' ) ? Smart_IDS_FIM::instance()->get_system_cron_command() : 'Install the FIM cron line shown in Settings → FIM.' )
				: 'Switch to System Cron in Settings → FIM for reliable scans on low-traffic sites.'
		);

		// 13. DB schema up to date
		$db_version = get_option( 'smart_ids_db_version', '' );
		$expected   = class_exists( 'Smart_IDS' ) && defined( '\\Smart_IDS::DB_VERSION' ) ? constant( 'Smart_IDS::DB_VERSION' ) : '1.1.0';
		$probes[] = $this->probe(
			'db_version',
			'DB schema version (' . ( $db_version ?: 'unknown' ) . ' / target ' . $expected . ')',
			$db_version === $expected,
			null,
			'Deactivate + reactivate the plugin to trigger dbDelta, or wait for the next plugins_loaded auto-upgrade.'
		);

		return new WP_REST_Response( array( 'probes' => $probes, 'ts' => Smart_IDS_Utils::display_time( current_time( 'mysql', true ), 'utc' ) ), 200 );
	}

	private function probe( string $id, string $label, bool $ok, ?string $forced_state = null, string $fix = '' ): array {
		$state = $forced_state ? $forced_state : ( $ok ? 'green' : 'red' );
		return array(
			'id'    => $id,
			'label' => $label,
			'state' => $state,
			'ok'    => $ok,
			'fix'   => $ok ? '' : $fix,
		);
	}

	public function handle_threat_details( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;
		$id     = isset( $request['id'] ) ? (int) $request['id'] : 0;
		$source = isset( $request['source'] ) ? sanitize_key( (string) $request['source'] ) : '';

		// 'blocklist' is the source used by the XAI Forensics Lab rows (Layer 3);
		// 'attack'/'layer0' are the Threats/Live-Activity feed sources.
		if ( ! $id || ! in_array( $source, array( 'attack', 'layer0', 'blocklist' ), true ) ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Invalid id/source' ), 400 );
		}

		if ( 'blocklist' === $source ) {
			// XAI lab row → read the decision straight from sids_blocklist. There
			// is no JSON `details` column here, so synthesize one from the row so
			// the drawer's Details + blocklist sections both render.
			$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$wpdb->prefix}sids_blocklist WHERE id = %d", $id ) ); // phpcs:ignore
			if ( ! $row ) {
				return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Not found' ), 404 );
			}
			$details = array(
				'file'      => $row->file_path,
				'file_hash' => $row->file_hash,
				'status'    => $row->status,
				'rf_score'  => (float) $row->rf_score,
				'ng_score'  => (float) $row->ng_score,
				'decision'  => $row->decision,
			);
			$event = $row->status ?: ( $row->decision ?: 'decision' );
			$ip    = $row->ip_address ?? '';
			$time  = $row->created_at;
		} else {
			$table = 'attack' === $source ? $wpdb->prefix . 'sids_attack_log' : $wpdb->prefix . 'sids_logs';
			$row   = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE id = %d", $id ) ); // phpcs:ignore
			if ( ! $row ) {
				return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Not found' ), 404 );
			}
			$details = json_decode( $row->details, true );
			if ( ! is_array( $details ) ) {
				$details = array();
			}
			$event = isset( $row->attack_type ) ? $row->attack_type : ( $row->event_type ?? '' );
			$ip    = $row->ip_address ?? '';
			$time  = $row->time;
		}

		// Related events from same IP (last 10, excluding this one).
		$related = array();
		if ( '' !== $ip ) {
			$related_rows = $wpdb->get_results( $wpdb->prepare(
				"(SELECT id, time, attack_type AS event, 'attack' AS source FROM {$wpdb->prefix}sids_attack_log WHERE ip_address = %s AND NOT (id = %d AND %s = 'attack') ORDER BY time DESC LIMIT 5)
				 UNION ALL
				 (SELECT id, time, event_type AS event, 'layer0' AS source FROM {$wpdb->prefix}sids_logs WHERE ip_address = %s AND NOT (id = %d AND %s = 'layer0') ORDER BY time DESC LIMIT 5)
				 ORDER BY time DESC LIMIT 10",
				$ip, $id, $source, $ip, $id, $source
			) ); // phpcs:ignore
			foreach ( $related_rows as $rr ) {
				$related[] = array(
					'id'     => (int) $rr->id,
					'time'   => Smart_IDS_Utils::display_time( (string) $rr->time, 'wp' ),
					'event'  => $rr->event,
					'source' => $rr->source,
				);
			}
		}

		// Related blocklist row if details contains a file path.
		$blocklist = null;
		$file_path = $details['file_path'] ?? $details['file'] ?? '';
		if ( '' !== $file_path ) {
			$bl_row = $wpdb->get_row( $wpdb->prepare(
				"SELECT id, status, rf_score, ng_score, decision, created_at FROM {$wpdb->prefix}sids_blocklist WHERE file_path = %s ORDER BY id DESC LIMIT 1",
				$file_path
			) ); // phpcs:ignore
			if ( $bl_row ) {
				$blocklist = array(
					'id'            => (int) $bl_row->id,
					'status'        => $bl_row->status,
					'rf'            => (float) $bl_row->rf_score,
					'ng'            => (float) $bl_row->ng_score,
					'decision'      => $bl_row->decision,
					'created_at'    => Smart_IDS_Utils::display_time( (string) $bl_row->created_at, 'wp' ),
					'forensics_url' => add_query_arg( array( 'page' => 'smart-ids-forensics', 'id' => (int) $bl_row->id ), admin_url( 'admin.php' ) ),
				);
			}
		}

		return new WP_REST_Response( array(
			'id'        => $id,
			'source'    => $source,
			'event'     => $event,
			'time'      => Smart_IDS_Utils::display_time( (string) $time, 'wp' ),
			'ip'        => $ip,
			'details'   => $details,
			'related'   => $related,
			'blocklist' => $blocklist,
		), 200 );
	}

	/**
	 * Purge rows from the Smart-IDS event log (sids_logs) on admin demand.
	 *
	 * Two knobs:
	 *   older_than_days (int)      0 = no age filter (everything matching scope)
	 *   scope ('all'|'fim_noise')  'fim_noise' restricts the delete to the
	 *       high-volume FIM Check-A drift rows (OLDER_VERSION / MISMATCH) that
	 *       the per-minute scan regenerates, so the admin can clear the backlog
	 *       without touching real security events.
	 *
	 * Destructive but bounded: only ever deletes from sids_logs, admin-only
	 * (manage_options) + REST-nonce protected. A single LOG_PURGE audit row is
	 * written afterwards so the purge itself stays traceable.
	 */
	public function handle_purge_logs( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;
		$table = $wpdb->prefix . 'sids_logs';

		$days  = max( 0, (int) $request->get_param( 'older_than_days' ) );
		$scope = sanitize_key( (string) $request->get_param( 'scope' ) );
		if ( ! in_array( $scope, array( 'all', 'fim_noise' ), true ) ) {
			$scope = 'all';
		}

		$where = array( '1=1' );
		$args  = array();

		if ( 'fim_noise' === $scope ) {
			$where[] = 'event_type IN (%s, %s)';
			$args[]  = 'FIM_CHECK_A_OLDER_VERSION';
			$args[]  = 'FIM_CHECK_A_MISMATCH';
		}

		if ( $days > 0 ) {
			// Compare against local wall-clock time, matching how rows are
			// written (current_time('mysql')). Avoids the discouraged
			// current_time('timestamp') call.
			$cutoff  = gmdate( 'Y-m-d H:i:s', time() + (int) ( (float) get_option( 'gmt_offset', 0 ) * HOUR_IN_SECONDS ) - $days * DAY_IN_SECONDS );
			$where[] = 'time < %s';
			$args[]  = $cutoff;
		}

		$where_sql = implode( ' AND ', $where );
		$sql       = "DELETE FROM {$table} WHERE {$where_sql}";
		$deleted   = ! empty( $args )
			? $wpdb->query( $wpdb->prepare( $sql, $args ) ) // phpcs:ignore WordPress.DB.PreparedSQL
			: $wpdb->query( $sql ); // phpcs:ignore WordPress.DB.PreparedSQL — no user input in this branch

		// Audit trail: record the purge itself.
		$wpdb->insert( $table, array(
			'time'       => current_time( 'mysql' ),
			'event_type' => 'LOG_PURGE',
			'severity'   => 3,
			'details'    => wp_json_encode( array(
				'deleted'         => (int) $deleted,
				'scope'           => $scope,
				'older_than_days' => $days,
				'by'              => wp_get_current_user()->user_login,
			) ),
			'ip_address' => Smart_IDS_Utils::get_client_ip(),
		) ); // phpcs:ignore

		$remaining = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table}" ); // phpcs:ignore

		return new WP_REST_Response( array(
			'status'    => 'ok',
			'deleted'   => (int) $deleted,
			'remaining' => $remaining,
			'scope'     => $scope,
			'days'      => $days,
		), 200 );
	}

	public function handle_health_strip( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;
		$data_dir = WP_CONTENT_DIR . '/smart-ids-data';

		// L0: prepend deployed + config present + .htaccess directive
		$l0_prepend  = file_exists( $data_dir . '/smart-ids-prepend.php' );
		$l0_config   = file_exists( $data_dir . '/smart-ids-config.php' );
		$l0_htaccess = file_exists( ABSPATH . '.htaccess' ) && false !== strpos( (string) @file_get_contents( ABSPATH . '.htaccess' ), 'auto_prepend_file' );
		$l0_score    = (int) $l0_prepend + (int) $l0_config + (int) $l0_htaccess;
		$l0_state    = 3 === $l0_score ? 'green' : ( 0 === $l0_score ? 'red' : 'yellow' );

		// ML: reachable
		$ml        = Smart_IDS::instance()->get_ml_client();
		$ml_health = $ml && method_exists( $ml, 'is_healthy' ) ? (bool) $ml->is_healthy() : false;
		$ml_state  = $ml_health ? 'green' : 'red';

		// LLM: enabled + key configured
		$llm      = Smart_IDS::instance()->get_llm_client();
		$llm_on   = $llm && $llm->is_enabled();
		$llm_key  = $llm && '' !== $llm->get_decrypted_api_key();
		$llm_url  = $llm && '' !== $llm->get_endpoint_url();
		if ( ! $llm_on ) {
			$llm_state = 'gray';
		} elseif ( $llm_key && $llm_url ) {
			$llm_state = 'green';
		} else {
			$llm_state = 'red';
		}

		// FIM: last scan recency.
		// Use smart_ids_fim_last_run (heartbeat option, written at scan completion)
		// for the same reason the infrastructure probe does — per-file last_checked
		// only moves when a file actually changes, so it goes stale on quiet sites.
		// Fall back to MAX(last_checked) for installs that haven't run a v1.2+ scan yet.
		$last_run = (string) get_option( 'smart_ids_fim_last_run', '' );
		if ( '' === $last_run ) {
			$last_run = (string) $wpdb->get_var( "SELECT MAX(last_checked) FROM {$wpdb->prefix}sids_fim_hashes" ); // phpcs:ignore
		}
		$fim_state  = 'red';
		$fim_age    = null;
		if ( $last_run ) {
			$fim_age = time() - strtotime( $last_run . ' UTC' );
			$fim_state = $fim_age < 300 ? 'green' : ( $fim_age < 3600 ? 'yellow' : 'red' );
		}

		// Alerts: unresolved quarantines
		$unresolved = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}sids_blocklist WHERE status IN ('pending_quarantine','quarantined','pending_block')" ); // phpcs:ignore
		if ( $unresolved <= 0 ) {
			$alerts_state = 'green';
		} elseif ( $unresolved <= 5 ) {
			$alerts_state = 'yellow';
		} else {
			$alerts_state = 'red';
		}

		return new WP_REST_Response( array(
			'l0'     => array( 'state' => $l0_state, 'detail' => sprintf( 'prepend=%s config=%s htaccess=%s', $l0_prepend ? '✓' : '✗', $l0_config ? '✓' : '✗', $l0_htaccess ? '✓' : '✗' ) ),
			'ml'     => array( 'state' => $ml_state, 'detail' => $ml_health ? 'reachable' : 'unreachable' ),
			'llm'    => array( 'state' => $llm_state, 'detail' => $llm_on ? ( $llm_key ? 'configured' : 'no key' ) : 'disabled' ),
			'fim'    => array( 'state' => $fim_state, 'detail' => null === $fim_age ? 'no scans yet' : sprintf( 'last scan %ds ago', $fim_age ) ),
			'alerts' => array( 'state' => $alerts_state, 'detail' => sprintf( '%d unresolved', $unresolved ) ),
		), 200 );
	}

	public function handle_dashboard_stats( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;
		$since = gmdate( 'Y-m-d H:i:s', strtotime( '-24 hours' ) );

		$blocked = (int) $wpdb->get_var( $wpdb->prepare(
			"SELECT COUNT(*) FROM {$wpdb->prefix}sids_attack_log WHERE time >= %s",
			$since
		) ); // phpcs:ignore
		$quarantined = (int) $wpdb->get_var( $wpdb->prepare(
			"SELECT COUNT(*) FROM {$wpdb->prefix}sids_blocklist WHERE created_at >= %s AND status IN ('pending_quarantine','quarantined','llm_block')",
			$since
		) ); // phpcs:ignore
		$locked = (int) $wpdb->get_var( "SELECT COUNT(DISTINCT ip_address) FROM {$wpdb->prefix}sids_ip_blocks WHERE lockout_time > NOW()" ); // phpcs:ignore

		// ML latency: median over last 100 pending_scans rows that have rf_score (proxy: time delta in seconds)
		// We don't currently log latency per call; report N/A for now.
		return new WP_REST_Response( array(
			'window_hours' => 24,
			'blocked'      => $blocked,
			'quarantined'  => $quarantined,
			'ips_locked'   => $locked,
		), 200 );
	}

	public function handle_pending_reviews( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;
		$limit = isset( $request['limit'] ) ? min( 50, max( 1, (int) $request['limit'] ) ) : 10;
		// `scope=priority` is what God's Eye Log Priority View asks for:
		// only rows the system has actually committed to (quarantined or
		// pending_block — pending_quarantine still counts as "awaiting
		// admin decision" and belongs in Action Required, not God's Eye).
		$scope         = isset( $request['scope'] ) ? sanitize_key( (string) $request['scope'] ) : '';
		$status_clause = "b.status IN ('pending_quarantine','quarantined','pending_block')";
		if ( 'priority' === $scope ) {
			$status_clause = "b.status IN ('quarantined','pending_block')";
		}

		$rows = $wpdb->get_results( $wpdb->prepare(
			"SELECT b.id, b.file_path, b.file_hash, b.status, b.rf_score, b.ng_score, b.decision, b.ip_address, b.created_at,
			        (SELECT MIN(expires_at) FROM {$wpdb->prefix}sids_notifications n WHERE n.bl_id = b.id AND n.used_at IS NULL) AS earliest_expiry
			   FROM {$wpdb->prefix}sids_blocklist b
			  WHERE {$status_clause}
			  ORDER BY b.created_at DESC
			  LIMIT %d",
			$limit
		) ); // phpcs:ignore
		$out = array();
		foreach ( $rows as $r ) {
			$out[] = array(
				'id'              => (int) $r->id,
				'file'            => $r->file_path,
				'basename'        => basename( $r->file_path ),
				'hash'            => $r->file_hash,
				'status'          => $r->status,
				'rf'              => (float) $r->rf_score,
				'ng'              => (float) $r->ng_score,
				'max'             => max( (float) $r->rf_score, (float) $r->ng_score ),
				'route'           => $r->decision,
				'ip'              => $r->ip_address,
				'created_at'      => Smart_IDS_Utils::display_time( (string) $r->created_at, 'wp' ),
				'earliest_expiry' => $r->earliest_expiry,
				'forensics_url'   => add_query_arg( array( 'page' => 'smart-ids-forensics', 'id' => (int) $r->id ), admin_url( 'admin.php' ) ),
			);
		}
		return new WP_REST_Response( array( 'rows' => $out, 'count' => count( $out ) ), 200 );
	}

	public function handle_activity_feed( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;
		$limit    = isset( $request['limit'] ) ? min( 200, max( 1, (int) $request['limit'] ) ) : 25;
		$category = isset( $request['category'] ) ? sanitize_key( (string) $request['category'] ) : '';
		$ip       = isset( $request['ip'] ) ? sanitize_text_field( (string) $request['ip'] ) : '';
		$since    = isset( $request['since'] ) ? sanitize_text_field( (string) $request['since'] ) : '';

		$attack_where = array( '1=1' );
		// Default sids_logs filter (Threats view): severity-driven.
		//
		// Severity ≥ 7 = "actual threat" — ML_BLOCK, LLM_MALICIOUS_BLOCK,
		// LAYER0_HOLD_BLOCKED, IMMUTABILITY_LOCK_DETECTED, LAYER0_C2_OBSERVED,
		// PROTECTED_FILE_ALERT, etc. These are what the admin needs to see.
		//
		// Severity ≤ 6 = "informational drift" — FIM_CHECK_A_MISMATCH,
		// FIM_CHECK_A_OLDER_VERSION, FIM_CHECK_B_DRIFT, FIM_NONCODE_DRIFT,
		// FIM_ML_ERROR, etc. These would flood the 100-row window every
		// minute and bury the real threats. Still available via the dedicated
		// `fim` category and via the FIM Baseline table on Layer 1.
		//
		// We also keep the family-name LIKE filter so we don't accidentally
		// surface unrelated WP-core sids_logs rows that might land here in
		// the future.
		$layer0_where = array(
			"severity >= 7
			 AND (event_type LIKE 'LAYER0_%'
			      OR event_type LIKE 'LLM_%'
			      OR event_type LIKE 'ML_%'
			      OR event_type LIKE 'IMMUTABILITY_%'
			      OR event_type LIKE 'FIM_%'
			      OR event_type LIKE 'PROTECTED_%'
			      OR event_type LIKE 'C2_%'
			      OR event_type LIKE 'IP_MANUAL_%'
			      OR event_type IN ('MAGIC_BYTE_SPOOFING','PHP_UPLOAD_BLOCKED','MAGIKA_DETECTED_EXECUTABLE','MIME_NOT_ALLOWED'))"
		);
		$attack_args  = array();
		$layer0_args  = array();

		// Category mapping: 'all' or '' returns everything; specific categories restrict.
		$attack_category_filter = null;
		$layer0_category_filter = null;
		switch ( $category ) {
			case 'waf':
				$attack_category_filter = "attack_type LIKE 'WAF_%'";
				$layer0_category_filter = '0=1'; // exclude all layer0
				break;
			case 'brute':
				$attack_category_filter = "attack_type LIKE 'BRUTE_FORCE_%'";
				$layer0_category_filter = '0=1';
				break;
			case 'honeytoken':
				$attack_category_filter = "attack_type = 'HONEYTOKEN_TRIGGERED'";
				$layer0_category_filter = '0=1';
				break;
			case 'layer0':
				$attack_category_filter = '0=1';
				$layer0_category_filter = "event_type LIKE 'LAYER0_%'";
				break;
			case 'deception':
				// Includes legacy LAYER0_DECEPTION_* events plus the new
				// observation-only LAYER0_C2_OBSERVED (v1.1.2+) so the log
				// stays continuous across the spec-compliance rename.
				$attack_category_filter = '0=1';
				$layer0_category_filter = "(event_type LIKE 'LAYER0_DECEPTION_%' OR event_type = 'LAYER0_C2_OBSERVED')";
				break;
			case 'llm':
				$attack_category_filter = '0=1';
				$layer0_category_filter = "event_type LIKE 'LLM_%'";
				break;
			case 'fim':
				// All FIM-related events: drift, mismatches, outdated-but-known,
				// ML errors on protected paths, etc. The events carry the file
				// path in details so the Threats listing acts as a "Modified
				// Files" browser when filtered to fim.
				$attack_category_filter = '0=1';
				$layer0_category_filter = "event_type IN ('FIM_CHECK_A_MISMATCH','FIM_CHECK_A_OLDER_VERSION','FIM_CHECK_B_DRIFT','FIM_NONCODE_DRIFT','FIM_ML_ERROR','PROTECTED_FILE_DRIFT')";
				break;
			case 'immutability':
				$attack_category_filter = '0=1';
				$layer0_category_filter = "event_type LIKE 'IMMUTABILITY_%'";
				break;
			case 'upload':
				$attack_category_filter = '0=1';
				$layer0_category_filter = "event_type IN ('MAGIC_BYTE_SPOOFING','PHP_UPLOAD_BLOCKED','MAGIKA_DETECTED_EXECUTABLE','MIME_NOT_ALLOWED')";
				break;
		}
		// When the admin explicitly picks a category, REPLACE the severity-gated
		// default rather than AND'ing on top. The default's `severity >= 7`
		// filter would otherwise hide low-severity FIM/upload events even
		// when the admin is on the category that's supposed to show them.
		if ( $attack_category_filter ) {
			$attack_where = array( '1=1', $attack_category_filter );
		}
		if ( $layer0_category_filter ) {
			$layer0_where = array( $layer0_category_filter );
		}

		if ( '' !== $ip ) {
			$attack_where[] = 'ip_address = %s';
			$layer0_where[] = 'ip_address = %s';
			$attack_args[]  = $ip;
			$layer0_args[]  = $ip;
		}
		if ( '' !== $since ) {
			$attack_where[] = 'time >= %s';
			$layer0_where[] = 'time >= %s';
			$attack_args[]  = $since;
			$layer0_args[]  = $since;
		}

		$attack_args[] = $limit;
		$layer0_args[] = $limit;

		$attack_sql = "SELECT id, time, attack_type AS event, ip_address, details, 'attack' AS source
		                 FROM {$wpdb->prefix}sids_attack_log
		                WHERE " . implode( ' AND ', $attack_where ) . "
		                ORDER BY time DESC LIMIT %d";
		$layer0_sql = "SELECT id, time, event_type AS event, ip_address, details, 'layer0' AS source
		                 FROM {$wpdb->prefix}sids_logs
		                WHERE " . implode( ' AND ', $layer0_where ) . "
		                ORDER BY time DESC LIMIT %d";

		$attacks = $wpdb->get_results( $wpdb->prepare( $attack_sql, $attack_args ) ); // phpcs:ignore
		$layer0  = $wpdb->get_results( $wpdb->prepare( $layer0_sql, $layer0_args ) ); // phpcs:ignore

		$merged = array_merge( (array) $attacks, (array) $layer0 );
		usort( $merged, function ( $a, $b ) {
			return strcmp( $b->time, $a->time );
		} );
		$merged = array_slice( $merged, 0, $limit );

		$out = array();
		foreach ( $merged as $r ) {
			$details = json_decode( $r->details, true );
			if ( ! is_array( $details ) ) {
				$details = array();
			}
			// Layer 0 events tend to use `file_path` while FIM/immutability
			// use `file` — normalize to a single field so the JS doesn't have
			// to know about both. Same for C2 URLs (singular vs plural).
			$file = '';
			if ( isset( $details['file'] ) ) {
				$file = (string) $details['file'];
			} elseif ( isset( $details['file_path'] ) ) {
				$file = (string) $details['file_path'];
			}
			$c2_host = '';
			$c2_url  = '';
			if ( isset( $details['c2_urls'] ) && is_array( $details['c2_urls'] ) && ! empty( $details['c2_urls'] ) ) {
				$c2_url  = (string) $details['c2_urls'][0];
			} elseif ( isset( $details['c2_url'] ) ) {
				$c2_url = (string) $details['c2_url'];
			}
			if ( '' !== $c2_url ) {
				$parsed = wp_parse_url( $c2_url );
				$c2_host = isset( $parsed['host'] ) ? strtolower( $parsed['host'] ) : '';
			}

			$out[] = array(
				'id'         => (int) $r->id,
				'time'       => Smart_IDS_Utils::display_time( (string) $r->time, 'wp' ),
				'event'      => $r->event,
				'source'     => $r->source,
				'ip'         => $r->ip_address,
				'summary'    => $this->summarize_event( $r->event, $details ),
				// Per-row data the Options column needs. Empty strings when
				// the event doesn't carry one.
				// The HTTP request URI that triggered the event (Layer 0 holds
				// carry this); empty for events with no inbound request.
				'url'        => isset( $details['uri'] ) ? (string) $details['uri'] : ( isset( $details['request_uri'] ) ? (string) $details['request_uri'] : '' ),
				'file'       => $file,
				'c2_url'     => $c2_url,
				'c2_host'    => $c2_host,
				'method'     => isset( $details['method'] )   ? (string) $details['method']   : '',
				'remediated' => isset( $details['remediated'] ) ? (bool) $details['remediated'] : null,
				// WAF-specific: the matched payload (truncated server-side)
				// and the attack category extracted from event_type.
				'payload'    => isset( $details['payload'] )  ? (string) $details['payload']  : '',
				'attack_key' => isset( $details['key'] )      ? (string) $details['key']      : '',
				'username'   => isset( $details['username'] ) ? (string) $details['username'] : '',
			);
		}
		return new WP_REST_Response( array( 'rows' => $out, 'count' => count( $out ) ), 200 );
	}

	public function handle_notifications_count( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;
		$now = current_time( 'mysql', true );
		$pending = (int) $wpdb->get_var( $wpdb->prepare(
			"SELECT COUNT(DISTINCT bl_id) FROM {$wpdb->prefix}sids_notifications
			  WHERE used_at IS NULL AND expires_at > %s AND bl_id > 0",
			$now
		) ); // phpcs:ignore
		return new WP_REST_Response( array( 'pending' => $pending ), 200 );
	}

	/**
	 * C2 Surveillance — aggregated view of observed outbound callbacks,
	 * grouped by host. Spec: Layer 0 only observes; the admin reviews this
	 * list and decides which hosts to add to the iptables block list.
	 */
	public function handle_c2_surveillance( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;
		$blocked = (array) get_option( 'smart_ids_iptables_c2_ips', array() );
		$blocked_set = array_flip( $blocked );

		// One row per distinct host. Aggregate counts, time range, sample
		// data. Limit 200 hosts (more than enough — beyond that is noise).
		// We also count inbound vs outbound hits separately so the admin can
		// tell at a glance whether a host is being called BY WP code (likely
		// legitimate) or by attacker-supplied payloads held at Layer 0 (almost
		// always malicious).
		//
		// Discriminator is the `method` column (set at write time):
		//   method = 'outbound' → WP-side wp_remote_* hook (Active_Defense)
		//   anything else       → inbound — Layer 0 extracted the URL from a
		//                                    held webshell's content.
		// Legacy rows pre-1.1.13 used attacker_ip='internal' as the marker —
		// the OR keeps them counted as outbound.
		$rows = $wpdb->get_results(
			"SELECT host,
			        COUNT(*)                                                                                              AS hits,
			        SUM(CASE WHEN method = 'outbound' OR attacker_ip = 'internal' THEN 1 ELSE 0 END)                      AS hits_outbound,
			        SUM(CASE WHEN method <> 'outbound' AND attacker_ip <> 'internal' AND attacker_ip <> '' THEN 1 ELSE 0 END) AS hits_inbound,
			        MIN(ts)                                                                                               AS first_seen,
			        MAX(ts)                                                                                               AS last_seen,
			        MAX(resolved_ip)                                                                                      AS resolved_ip,
			        COUNT(DISTINCT source_file)                                                                           AS file_count,
			        COUNT(DISTINCT attacker_ip)                                                                           AS attacker_count
			   FROM {$wpdb->prefix}sids_deception_log
			  WHERE host != '' AND host IS NOT NULL
			  GROUP BY host
			  ORDER BY MAX(ts) DESC
			  LIMIT 200"
		); // phpcs:ignore

		$out = array();
		foreach ( $rows as $r ) {
			$status = 'observe';
			if ( isset( $blocked_set[ $r->resolved_ip ] ) || isset( $blocked_set[ $r->host ] ) ) {
				$status = 'blocked';
			}
			$inbound  = (int) $r->hits_inbound;
			$outbound = (int) $r->hits_outbound;
			// Direction label: 'inbound' (any inbound hits at all → it's an
			// attacker-driven callback), 'outbound' (only WP-side), 'both'
			// (host has been seen on both sides — rare but possible if a
			// legitimate host gets hijacked or an attacker happens to call
			// out to a well-known API).
			$direction = $inbound > 0 && $outbound > 0 ? 'both'
			           : ( $inbound > 0 ? 'inbound' : 'outbound' );
			$out[] = array(
				'host'           => $r->host,
				'resolved_ip'    => $r->resolved_ip ?: '',
				'hits'           => (int) $r->hits,
				'hits_inbound'   => $inbound,
				'hits_outbound'  => $outbound,
				'direction'      => $direction,
				'file_count'     => (int) $r->file_count,
				'attacker_count' => (int) $r->attacker_count,
				'first_seen'     => $r->first_seen,
				'last_seen'      => $r->last_seen,
				'status'         => $status,
			);
		}
		return new WP_REST_Response( array( 'rows' => $out, 'count' => count( $out ) ), 200 );
	}

	/**
	 * C2 Connections Log — raw stream from sids_deception_log, with a derived
	 * `direction` field on each row. Filters:
	 *   ?direction=inbound   — only attacker-driven C2 callbacks (attacker_ip != 'internal')
	 *   ?direction=outbound  — only WP-code outbound calls (attacker_ip = 'internal')
	 *   ?direction=both      — everything (default)
	 *   ?limit=N             — max rows, capped at 200 (default 50)
	 */
	public function handle_c2_events( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;
		$direction = sanitize_key( (string) $request->get_param( 'direction' ) );
		$limit     = min( 200, max( 1, (int) ( $request->get_param( 'limit' ) ?: 50 ) ) );

		// Discriminator: `method` column. 'outbound' = WP-side call; anything
		// else = Layer 0 extracted the URL from a held webshell payload.
		// Legacy rows pre-1.1.13 stored attacker_ip='internal' as the
		// outbound marker — the OR keeps them treated correctly.
		$where = '1=1';
		switch ( $direction ) {
			case 'inbound':
				$where = "method <> 'outbound' AND attacker_ip <> 'internal' AND attacker_ip <> ''";
				break;
			case 'outbound':
				$where = "(method = 'outbound' OR attacker_ip = 'internal')";
				break;
		}

		$rows = $wpdb->get_results( $wpdb->prepare(
			"SELECT id, ts, attacker_ip, c2_url, host, resolved_ip, source_file, method
			   FROM {$wpdb->prefix}sids_deception_log
			  WHERE {$where}
			  ORDER BY ts DESC
			  LIMIT %d",
			$limit
		) ); // phpcs:ignore

		$out = array();
		foreach ( $rows as $r ) {
			$is_outbound = ( 'outbound' === $r->method ) || ( 'internal' === $r->attacker_ip );
			$is_inbound  = ( ! $is_outbound && '' !== $r->attacker_ip );
			$out[] = array(
				'id'          => (int) $r->id,
				'time'        => Smart_IDS_Utils::display_time( (string) $r->ts, 'wp' ),
				'direction'   => $is_outbound ? 'outbound' : ( $is_inbound ? 'inbound' : 'unknown' ),
				'attacker_ip' => $r->attacker_ip,
				'c2_url'      => $r->c2_url,
				'host'        => $r->host,
				'resolved_ip' => $r->resolved_ip,
				'source_file' => $r->source_file,
				'method'      => $r->method,
			);
		}
		return new WP_REST_Response( array( 'rows' => $out, 'count' => count( $out ) ), 200 );
	}

	/**
	 * Live PHP Traffic — unified inbound + outbound ledger.
	 *
	 * Inbound: every PHP request, read from the flat NDJSON file the Layer 0
	 * prepend appends to (smart-ids-data/traffic.log). This is the only source
	 * that sees direct-access webshell hits (WordPress never boots for those),
	 * and it carries the full request URL + the heuristic score.
	 *
	 * Outbound: the site's own egress, read from sids_deception_log
	 * (method='outbound'). URL is visible for wp_remote_* calls; see the C2
	 * notes for the curl / TLS limitations.
	 *
	 * Both directions are merged, newest-first, and capped by `limit`.
	 */
	public function handle_traffic( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;
		$limit     = isset( $request['limit'] ) ? min( 500, max( 1, (int) $request['limit'] ) ) : 100;
		$direction = isset( $request['direction'] ) ? sanitize_key( (string) $request['direction'] ) : '';

		$rows = array();

		// --- Inbound: tail the flat traffic log -----------------------------
		if ( 'outbound' !== $direction ) {
			$log = WP_CONTENT_DIR . '/smart-ids-data/traffic.log';
			if ( is_readable( $log ) ) {
				// Read the tail without slurping a 5 MB file into memory line by
				// line: pull the last ~128 KB, which comfortably covers `limit`.
				$bytes = 131072;
				$size  = (int) @filesize( $log );
				$fh    = @fopen( $log, 'rb' );
				$buf   = '';
				if ( $fh ) {
					if ( $size > $bytes ) {
						@fseek( $fh, -$bytes, SEEK_END );
						@fgets( $fh ); // discard the partial first line
					}
					while ( false !== ( $line = fgets( $fh ) ) ) {
						$buf .= $line;
					}
					@fclose( $fh );
				}
				$lines = array_filter( explode( "\n", $buf ) );
				$lines = array_slice( $lines, -$limit );
				foreach ( $lines as $line ) {
					$d = json_decode( $line, true );
					if ( ! is_array( $d ) || empty( $d['u'] ) ) {
						continue;
					}
					$score = isset( $d['s'] ) ? (int) $d['s'] : -1;
					$rows[] = array(
						'direction' => 'inbound',
						'time'      => isset( $d['t'] ) ? Smart_IDS_Utils::display_time( (string) $d['t'], 'utc' ) : '',
						'ip'        => isset( $d['ip'] ) ? (string) $d['ip'] : '',
						'http'      => isset( $d['m'] ) ? (string) $d['m'] : '',
						'url'       => (string) $d['u'],
						'file'      => isset( $d['f'] ) ? $this->display_path( (string) $d['f'] ) : '',
						'score'     => $score,
						'verdict'   => $this->traffic_verdict( $score ),
					);
				}
			}
		}

		// --- Outbound: the site's own egress from the C2 table --------------
		if ( 'inbound' !== $direction ) {
			$out_rows = $wpdb->get_results( $wpdb->prepare(
				"SELECT ts, attacker_ip, c2_url, host, resolved_ip, source_file, method
				   FROM {$wpdb->prefix}sids_deception_log
				  WHERE method = 'outbound' OR attacker_ip = 'internal'
				  ORDER BY ts DESC
				  LIMIT %d",
				$limit
			) ); // phpcs:ignore
			foreach ( (array) $out_rows as $r ) {
				$rows[] = array(
					'direction' => 'outbound',
					'time'      => Smart_IDS_Utils::display_time( (string) $r->ts, 'wp' ),
					'ip'        => (string) ( $r->resolved_ip ?: $r->host ),
					'http'      => '',
					'url'       => (string) $r->c2_url,
					'file'      => $r->source_file ? $this->display_path( (string) $r->source_file ) : '',
					'score'     => null,
					'verdict'   => 'egress',
				);
			}
		}

		// Newest-first across both sources, then cap.
		usort( $rows, function ( $a, $b ) {
			return strcmp( $b['time'], $a['time'] );
		} );
		$rows = array_slice( $rows, 0, $limit );

		return new WP_REST_Response( array( 'rows' => $rows, 'count' => count( $rows ) ), 200 );
	}

	/**
	 * Map a Layer 0 heuristic score to a short human verdict for the Traffic
	 * panel. Negative scores are the prepend's sentinel markers.
	 */
	private function traffic_verdict( int $score ): string {
		if ( -2 === $score ) { return 'blocked'; }   // known-bad, blocklist 404
		if ( -1 === $score ) { return 'pass'; }       // scan skipped (wp-admin/includes)
		if ( $score >= 50 )  { return 'held'; }       // synchronous hold + ML
		if ( $score >= 30 )  { return 'scan'; }       // async background scan
		return 'pass';
	}

	/**
	 * C2 Surveillance detail — every event for a single host, with payload
	 * snippets and source files. Used by the side drawer.
	 */
	public function handle_c2_surveillance_detail( WP_REST_Request $request ): WP_REST_Response {
		global $wpdb;
		$host = sanitize_text_field( wp_unslash( $request->get_param( 'host' ) ) );
		if ( '' === $host ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'host required' ), 400 );
		}
		$rows = $wpdb->get_results( $wpdb->prepare(
			"SELECT id, ts, attacker_ip, c2_url, resolved_ip, source_file, method
			   FROM {$wpdb->prefix}sids_deception_log
			  WHERE host = %s
			  ORDER BY ts DESC
			  LIMIT 200",
			$host
		) ); // phpcs:ignore

		$blocked = (array) get_option( 'smart_ids_iptables_c2_ips', array() );
		$blocked_set = array_flip( $blocked );
		$resolved_ip = $rows ? ( $rows[0]->resolved_ip ?: '' ) : '';
		$is_blocked = isset( $blocked_set[ $resolved_ip ] ) || isset( $blocked_set[ $host ] );

		return new WP_REST_Response( array(
			'host'        => $host,
			'resolved_ip' => $resolved_ip,
			'is_blocked'  => $is_blocked,
			'flows'       => $rows,
			'count'       => count( $rows ),
		), 200 );
	}

	/**
	 * POST /c2-block — admin commits to enforce. Adds the host's resolved IP
	 * (or the host itself if no IP available) to the managed list. Layer 2's
	 * sync_iptables_rules() then materializes the iptables rule.
	 */
	public function handle_c2_block( WP_REST_Request $request ): WP_REST_Response {
		$params = $request->get_json_params();
		$host   = isset( $params['host'] ) ? sanitize_text_field( wp_unslash( $params['host'] ) ) : '';
		if ( '' === $host ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'host required' ), 400 );
		}

		// Prefer the resolved IP we already captured. Fall back to a fresh
		// gethostbyname (in case Layer 0 saw it before resolution worked).
		global $wpdb;
		$ip = (string) $wpdb->get_var( $wpdb->prepare(
			"SELECT resolved_ip FROM {$wpdb->prefix}sids_deception_log
			  WHERE host = %s AND resolved_ip != ''
			  ORDER BY ts DESC LIMIT 1",
			$host
		) ); // phpcs:ignore
		if ( '' === $ip ) {
			$resolved = gethostbyname( $host );
			if ( $resolved && $resolved !== $host && filter_var( $resolved, FILTER_VALIDATE_IP ) ) {
				$ip = $resolved;
			}
		}
		if ( '' === $ip ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Could not resolve host to an IP' ), 422 );
		}

		$list = (array) get_option( 'smart_ids_iptables_c2_ips', array() );
		if ( ! in_array( $ip, $list, true ) ) {
			$list[] = $ip;
			update_option( 'smart_ids_iptables_c2_ips', array_values( $list ), false );
		}
		update_option( 'smart_ids_iptables_enabled', true, false );

		// Push to the kernel chain right now.
		if ( class_exists( 'Smart_IDS_Active_Defense' ) ) {
			Smart_IDS_Active_Defense::instance()->sync_iptables_rules();
		}

		$this->log_admin_action( 'C2_HOST_BLOCKED', array( 'host' => $host, 'ip' => $ip ) );
		$notif = Smart_IDS::instance()->get_notifications();
		if ( $notif ) {
			$notif->notify_event(
				'c2_host_blocked',
				$host,
				__( 'C2 host added to block list', 'smart-ids' ),
				sprintf( __( "An admin added a C2 host to the iptables block list.\n\nHost: %s\nIP: %s\n\nOutbound traffic to this host is now dropped at the kernel.", 'smart-ids' ), $host, $ip )
			);
		}
		return new WP_REST_Response( array( 'status' => 'ok', 'host' => $host, 'ip' => $ip ), 200 );
	}

	/**
	 * POST /c2-unblock — admin removes the host from enforcement.
	 */
	public function handle_c2_unblock( WP_REST_Request $request ): WP_REST_Response {
		$params = $request->get_json_params();
		$host   = isset( $params['host'] ) ? sanitize_text_field( wp_unslash( $params['host'] ) ) : '';
		if ( '' === $host ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'host required' ), 400 );
		}

		global $wpdb;
		$ip = (string) $wpdb->get_var( $wpdb->prepare(
			"SELECT resolved_ip FROM {$wpdb->prefix}sids_deception_log
			  WHERE host = %s AND resolved_ip != ''
			  ORDER BY ts DESC LIMIT 1",
			$host
		) ); // phpcs:ignore

		$list = (array) get_option( 'smart_ids_iptables_c2_ips', array() );
		$list = array_values( array_filter( $list, function ( $entry ) use ( $ip, $host ) {
			return $entry !== $ip && $entry !== $host;
		} ) );
		update_option( 'smart_ids_iptables_c2_ips', $list, false );

		if ( class_exists( 'Smart_IDS_Active_Defense' ) ) {
			Smart_IDS_Active_Defense::instance()->sync_iptables_rules();
		}

		$this->log_admin_action( 'C2_HOST_UNBLOCKED', array( 'host' => $host, 'ip' => $ip ) );
		$notif = Smart_IDS::instance()->get_notifications();
		if ( $notif ) {
			$notif->notify_event(
				'c2_host_unblocked',
				$host,
				__( 'C2 host removed from block list', 'smart-ids' ),
				sprintf( __( "An admin removed a C2 host from the iptables block list.\n\nHost: %s\nIP: %s\n\nOutbound traffic to this host is allowed again.", 'smart-ids' ), $host, $ip ?: 'n/a' )
			);
		}
		return new WP_REST_Response( array( 'status' => 'ok', 'host' => $host ), 200 );
	}

	private function log_admin_action( string $type, array $details ): void {
		global $wpdb;
		$wpdb->insert( $wpdb->prefix . 'sids_logs', array(
			'time'       => current_time( 'mysql' ),
			'event_type' => $type,
			'severity'   => 5,
			'details'    => wp_json_encode( array_merge( $details, array( 'admin_user_id' => get_current_user_id() ) ) ),
			'ip_address' => Smart_IDS_Utils::get_client_ip(),
		) ); // phpcs:ignore
	}

	private function summarize_event( string $event, array $details ): string {
		// The HTTP request URI that triggered the event (Layer 0 captures this
		// as `uri`; FIM/upload events don't carry one). Truncated for the feed
		// row — the full value is always available in the forensics drawer.
		$uri = (string) ( $details['uri'] ?? $details['request_uri'] ?? '' );
		$via = '' !== $uri ? ' via ' . ( strlen( $uri ) > 80 ? substr( $uri, 0, 80 ) . '…' : $uri ) : '';
		switch ( true ) {
			case 0 === strpos( $event, 'WAF_' ):
				$cat = isset( $details['category'] ) ? $details['category'] : substr( $event, 4 );
				$pay = isset( $details['payload'] ) ? substr( (string) $details['payload'], 0, 60 ) : '';
				return sprintf( '%s blocked — %s', $cat, $pay );
			case 'BRUTE_FORCE_FAILURE' === $event:
			case 'BRUTE_FORCE_LOCKOUT' === $event:
				return sprintf( 'Login fail (%s) for "%s"', $details['attempts'] ?? '?', $details['username'] ?? '?' );
			case 'HONEYTOKEN_TRIGGERED' === $event:
				return sprintf( 'Honey token hit: %s', $details['uri'] ?? '' );
			case 'LAYER0_HOLD_BLOCKED' === $event:
				return sprintf( 'L0 blocked %s%s (RF=%.2f NG=%.2f)', basename( (string) ( $details['file_path'] ?? '' ) ), $via, (float) ( $details['rf_score'] ?? 0 ), (float) ( $details['ngram_score'] ?? 0 ) );
			case 'LAYER0_HOLD_QUARANTINE' === $event:
				return sprintf( 'L0 quarantined %s%s (RF=%.2f NG=%.2f)', basename( (string) ( $details['file_path'] ?? '' ) ), $via, (float) ( $details['rf_score'] ?? 0 ), (float) ( $details['ngram_score'] ?? 0 ) );
			case 'LAYER0_HOLD_PASSED' === $event:
				return sprintf( 'L0 held %s%s — cleared by ML (RF=%.2f NG=%.2f)', basename( (string) ( $details['file_path'] ?? '' ) ), $via, (float) ( $details['rf_score'] ?? 0 ), (float) ( $details['ngram_score'] ?? 0 ) );
			case 'LAYER0_ML_TIMEOUT_RELEASED' === $event:
				return sprintf( 'L0 ML timeout — released %s%s (score=%s)', basename( (string) ( $details['file_path'] ?? '' ) ), $via, $details['score'] ?? '?' );
			case 'LAYER0_DECEPTION_ACTIVE' === $event:
				return sprintf( 'Deception triggered against C2 %s', $details['c2_url'] ?? '' );
			case 'LAYER0_DECEPTION_UNAVAILABLE' === $event:
				return sprintf( 'C2 detected but block unavailable: %s', $details['c2_url'] ?? '' );
			case 'LAYER0_C2_OBSERVED' === $event:
				$urls = isset( $details['c2_urls'] ) && is_array( $details['c2_urls'] ) ? $details['c2_urls'] : array();
				$file = basename( (string) ( $details['file_path'] ?? '' ) );
				$first = $urls ? (string) $urls[0] : '';
				$more  = count( $urls ) > 1 ? sprintf( ' (+%d more)', count( $urls ) - 1 ) : '';
				return sprintf( '%s%s observed C2 %s%s', $file ?: 'webshell', $via, $first, $more );
			case 'LLM_BENIGN_RELEASE' === $event:
				return sprintf( 'LLM released %s as benign', basename( (string) ( $details['file'] ?? '' ) ) );
			case 'LLM_MALICIOUS_BLOCK' === $event:
				return sprintf( 'LLM confirmed malicious: %s', basename( (string) ( $details['file'] ?? '' ) ) );
			case 'ML_BLOCK' === $event:
				return sprintf( 'ML block: %s (route=%s)', basename( (string) ( $details['file'] ?? '' ) ), $details['route'] ?? '' );
			case 'FIM_CHECK_A_MISMATCH' === $event:
				return sprintf( 'WP core checksum mismatch (no version matched): %s', $this->display_path( (string) ( $details['file'] ?? '' ) ) );
			case 'FIM_CHECK_A_OLDER_VERSION' === $event:
				return sprintf( 'WP core file outdated — matches v%s: %s', $details['matched_ver'] ?? '?', $this->display_path( (string) ( $details['file'] ?? '' ) ) );
			case 'FIM_CHECK_B_DRIFT' === $event:
				return sprintf( 'File modified (PHP): %s', $this->display_path( (string) ( $details['file'] ?? '' ) ) );
			case 'FIM_NONCODE_DRIFT' === $event:
				return sprintf( 'File modified (non-PHP): %s', $this->display_path( (string) ( $details['file'] ?? '' ) ) );
			case 'PROTECTED_FILE_DRIFT' === $event:
				return sprintf( 'Protected file modified: %s', $this->display_path( (string) ( $details['file'] ?? '' ) ) );
			case 'FIM_ML_ERROR' === $event:
				return sprintf( 'FIM/ML error on %s: %s', basename( (string) ( $details['file'] ?? '' ) ), substr( (string) ( $details['error'] ?? '' ), 0, 60 ) );
			case 'IMMUTABILITY_LOCK_DETECTED' === $event:
				$remediated = ! empty( $details['remediated'] );
				return sprintf(
					'%s lock on %s (%s) — %s',
					strtoupper( (string) ( $details['flag'] ?? '?' ) ),
					$this->display_path( (string) ( $details['file'] ?? '' ) ),
					$details['os'] ?? '?',
					$remediated ? 'auto-remediated ✓' : 'MANUAL ACTION REQUIRED ✗'
				);
			case 'MAGIC_BYTE_SPOOFING' === $event:
				return sprintf( 'PHP shebang inside fake-extension upload: %s', $details['file'] ?? '?' );
			case 'PHP_UPLOAD_BLOCKED' === $event:
				return sprintf( 'PHP-extension upload rejected: %s', $details['file'] ?? '?' );
			case 'MAGIKA_DETECTED_EXECUTABLE' === $event:
				return sprintf( 'Magika identified as executable: %s — %s', $details['file'] ?? '?', $details['reason'] ?? '' );
			case 'MIME_NOT_ALLOWED' === $event:
				return sprintf( 'MIME not in allow-list (fallback path): %s', $details['file'] ?? '?' );
			default:
				return $event;
		}
	}

	public function handle_hold_result( WP_REST_Request $request ): WP_REST_Response {
		$key = $request->get_header( 'X-Smart-IDS-Prepend-Key' );
		if ( $key !== get_option( 'smart_ids_ml_api_key', '' ) ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Unauthorized' ), 401 );
		}
		$params = $request->get_json_params();
		if ( empty( $params['file_path'] ) || empty( $params['file_hash'] ) || ! isset( $params['ml_result'] ) || ! is_array( $params['ml_result'] ) ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Missing parameters' ), 400 );
		}
		$file_path = sanitize_text_field( wp_unslash( $params['file_path'] ) );
		$file_hash = sanitize_text_field( wp_unslash( $params['file_hash'] ) );
		$ip        = isset( $params['ip'] ) ? sanitize_text_field( wp_unslash( $params['ip'] ) ) : '';
		$score     = isset( $params['score'] ) ? (int) $params['score'] : 0;
		$uri       = isset( $params['request_uri'] ) ? sanitize_text_field( wp_unslash( $params['request_uri'] ) ) : '';
		$ml_result = (array) $params['ml_result'];

		// Refuse to act on files that vanished between the prepend's check and now —
		// avoids creating phantom blocklist rows for ephemeral request scripts.
		if ( ! file_exists( $file_path ) ) {
			return new WP_REST_Response( array( 'status' => 'skipped', 'reason' => 'file_missing' ), 200 );
		}

		global $wpdb;
		// Skip if a recent decision for this hash already exists (idempotency for retries).
		$bl_table = $wpdb->prefix . 'sids_blocklist';
		$existing = $wpdb->get_var( $wpdb->prepare(
			"SELECT id FROM {$bl_table} WHERE file_hash = %s AND status NOT IN ('released','llm_confirmed_benign') ORDER BY id DESC LIMIT 1",
			$file_hash
		) ); // phpcs:ignore
		if ( $existing ) {
			return new WP_REST_Response( array( 'status' => 'skipped', 'reason' => 'already_decided', 'bl_id' => (int) $existing ), 200 );
		}

		$out = Smart_IDS_Decision::apply( $ml_result, $file_path, $file_hash, $ip, 'layer0_hold' );

		// Mirror to pending_scans for admin-UI visibility, matching the async-scan path.
		$pending_status = $out['final_action'] ?? 'pass';
		$wpdb->insert( $wpdb->prefix . 'sids_pending_scans', array(
			'file_path'   => $file_path,
			'file_hash'   => $file_hash,
			'request_ip'  => $ip,
			'request_uri' => $uri,
			'score'       => $score,
			'route'       => $out['route'] ?? '',
			'rf_score'    => $out['rf'] ?? 0.0,
			'ng_score'    => $out['ng'] ?? 0.0,
			'status'      => $pending_status,
		), array( '%s', '%s', '%s', '%s', '%d', '%s', '%f', '%f', '%s' ) ); // phpcs:ignore

		// Opt-in (default off) heads-up that Layer 0 held a request for deep
		// analysis (score ≥ 50). Throttled per file hash. Note: a resulting
		// block/quarantine also sends its own critical alert from Decision::apply.
		$notif = Smart_IDS::instance()->get_notifications();
		if ( $notif ) {
			$notif->notify_event(
				'layer0_hold',
				$file_hash,
				__( 'Layer 0 HOLD path triggered', 'smart-ids' ),
				sprintf( __( "Layer 0 held a request for deep analysis (suspicion score %d).\n\nFile: %s\nRequest IP: %s\nURI: %s\nOutcome: %s (route %s)", 'smart-ids' ), $score, $file_path, $ip ?: 'n/a', $uri ?: 'n/a', $out['final_action'] ?? 'pass', $out['route'] ?? '' )
			);
		}

		return new WP_REST_Response( array( 'status' => 'ok', 'decision' => array(
			'action' => $out['final_action'] ?? 'pass',
			'route'  => $out['route'] ?? '',
			'bl_id'  => $out['bl_id'] ?? 0,
		) ), 200 );
	}

	public function handle_deception_event( WP_REST_Request $request ): WP_REST_Response {
		$key = $request->get_header( 'X-Smart-IDS-Prepend-Key' );
		if ( $key !== get_option( 'smart_ids_ml_api_key', '' ) ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Unauthorized' ), 401 );
		}
		$params      = $request->get_json_params();
		$attacker_ip = isset( $params['attacker_ip'] ) ? sanitize_text_field( wp_unslash( $params['attacker_ip'] ) ) : '';
		$c2_url      = isset( $params['c2_url'] ) ? esc_url_raw( wp_unslash( $params['c2_url'] ) ) : '';
		$file_path   = isset( $params['file_path'] ) ? sanitize_text_field( wp_unslash( $params['file_path'] ) ) : '';
		$method      = isset( $params['method'] ) ? sanitize_key( wp_unslash( $params['method'] ) ) : 'none';
		$blocked     = ! empty( $params['blocked'] );
		$extra       = isset( $params['extra'] ) && is_array( $params['extra'] ) ? $params['extra'] : array();

		if ( '' === $attacker_ip || '' === $c2_url ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Missing parameters' ), 400 );
		}

		// Layer 0 only observes; populate host + resolved_ip + source_file so
		// the admin UI can group by host and offer per-row block actions.
		$host        = isset( $extra['host'] ) ? sanitize_text_field( wp_unslash( $extra['host'] ) ) : '';
		$resolved_ip = isset( $extra['resolved_ip'] ) ? sanitize_text_field( wp_unslash( $extra['resolved_ip'] ) ) : '';
		if ( '' === $host ) {
			$parsed = wp_parse_url( $c2_url );
			$host   = isset( $parsed['host'] ) ? strtolower( $parsed['host'] ) : '';
		}

		global $wpdb;
		$wpdb->insert( $wpdb->prefix . 'sids_deception_log', array(
			'ts'          => current_time( 'mysql' ),
			'attacker_ip' => $attacker_ip,
			'c2_url'      => $c2_url,
			'host'        => $host,
			'resolved_ip' => $resolved_ip,
			'source_file' => $file_path,
			'method'      => $method ?: 'observe',
		), array( '%s', '%s', '%s', '%s', '%s', '%s', '%s' ) ); // phpcs:ignore

		do_action( 'smart_ids_c2_callback_detected', $attacker_ip, $c2_url, $file_path, array_merge( $extra, array( 'method' => $method, 'blocked' => $blocked ) ) );

		$notif = Smart_IDS::instance()->get_notifications();
		// should_send() applies BOTH the admin opt-in checkbox and a 1-hour throttle
		// keyed on the host, so an attacker hammering a webshell produces ONE heads-up
		// email, not a storm. The C2 Surveillance UI is the real review surface.
		// A request the Layer 2 outbound firewall actually DROPPED is reported under
		// 'c2_blocked'; an observe-only callback under 'c2_observed' — never both, so
		// a single network event maps to a single email.
		if ( $notif ) {
			if ( $blocked ) {
				$notif->notify_event(
					'c2_blocked',
					$host,
					sprintf( __( 'Smart-IDS C2 Blocked: %s', 'smart-ids' ), $host ?: 'unknown' ),
					sprintf(
						__( "The Layer 2 outbound firewall BLOCKED a C2 callback.\nC2 URL: %s\nHost: %s\nResolved IP: %s\nAttacker IP: %s\nSource file: %s\n\nReview in Settings → C2 Surveillance.", 'smart-ids' ),
						$c2_url, $host ?: 'unknown', $resolved_ip ?: 'n/a', $attacker_ip, $file_path
					)
				);
			} elseif ( $notif->should_send( 'c2_observed', $host ) ) {
				$subject = sprintf( __( 'Smart-IDS C2 Observed: %s', 'smart-ids' ), $host ?: 'unknown' );
				$msg = sprintf(
					__( "Smart-IDS observed a C2 callback to %s.\nC2 URL: %s\nResolved IP: %s\nAttacker IP: %s\nSource file: %s\n\nReview and block in Settings → C2 Surveillance.", 'smart-ids' ),
					$host ?: 'unknown',
					$c2_url,
					$resolved_ip ?: 'n/a',
					$attacker_ip,
					$file_path
				);
				$notif->email_admin( $subject, $msg );
			}
		}

		return new WP_REST_Response( array( 'status' => 'ok', 'blocked' => $blocked ), 200 );
	}

	public function handle_scan_trigger( WP_REST_Request $request ): WP_REST_Response {
		$params    = $request->get_json_params();
		$scan_type = isset( $params['scan_type'] ) ? sanitize_key( wp_unslash( $params['scan_type'] ) ) : '';

		$valid = array( 'fim_scan', 'active_defense', 'immutability', 'full_sweep', 'targeted_scan' );
		if ( ! in_array( $scan_type, $valid, true ) ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Invalid or missing scan_type' ), 400 );
		}

		// targeted_scan requires a file_path param. Validate up-front so we
		// can return a 400 synchronously instead of failing inside shutdown.
		$file_path = '';
		if ( 'targeted_scan' === $scan_type ) {
			$file_path = isset( $params['file_path'] ) ? (string) $params['file_path'] : '';
			if ( '' === $file_path ) {
				return new WP_REST_Response( array( 'status' => 'error', 'message' => 'file_path required for targeted_scan' ), 400 );
			}
			$real = realpath( $file_path );
			$abs  = rtrim( realpath( ABSPATH ) ?: ABSPATH, '/' );
			if ( false === $real || strpos( $real, $abs ) !== 0 ) {
				return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Path outside ABSPATH' ), 403 );
			}
			if ( ! is_file( $real ) ) {
				return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Not a regular file' ), 400 );
			}
			$file_path = $real;
		}

		// If a scan is already running for this type, refuse rather than stack runs.
		if ( class_exists( 'Smart_IDS_Scan_Status' ) ) {
			$existing = Smart_IDS_Scan_Status::get( $scan_type );
			if ( $existing && 'running' === ( $existing['state'] ?? '' ) && ( microtime( true ) - ( $existing['updated_at'] ?? 0 ) ) < 60 ) {
				return new WP_REST_Response( array( 'status' => 'busy', 'scan_type' => $scan_type, 'message' => 'A scan of this type is already running.' ), 409 );
			}
			// For full_sweep, also reset the three child transients so the JS
			// poller doesn't count stale `complete` states from a previous run
			// as "this run is already done" and stop polling immediately.
			// renderFullSweep treats `complete`-state children as finished work;
			// without this reset, the previous sweep's completion would mask
			// the new sweep entirely.
			if ( 'full_sweep' === $scan_type ) {
				foreach ( array( 'fim_scan', 'active_defense', 'immutability' ) as $child ) {
					Smart_IDS_Scan_Status::start( $child, 0, __( 'Waiting for full sweep…', 'smart-ids' ) );
				}
			}
			Smart_IDS_Scan_Status::start( $scan_type, 0, __( 'Queued', 'smart-ids' ) );
		}

		// Send 202 to the client now; flush the response; run the scan synchronously after.
		// We can't return early from a REST callback and keep running, so we mimic the pattern:
		// emit the response, flush, then run.
		nocache_headers();
		$response = new WP_REST_Response( array( 'status' => 'queued', 'scan_type' => $scan_type ), 202 );

		// Hook to fire AFTER the REST response is sent.
		add_action( 'shutdown', function () use ( $scan_type, $file_path ) {
			if ( function_exists( 'fastcgi_finish_request' ) ) {
				@fastcgi_finish_request();
			}
			@ignore_user_abort( true );
			@set_time_limit( 300 );
			try {
				switch ( $scan_type ) {
					case 'fim_scan':
						if ( class_exists( 'Smart_IDS_FIM' ) ) { Smart_IDS_FIM::instance()->run_full_scan(); }
						break;
					case 'active_defense':
						if ( class_exists( 'Smart_IDS_Active_Defense' ) ) { Smart_IDS_Active_Defense::instance()->scan_recent_files(); }
						break;
					case 'immutability':
						if ( class_exists( 'Smart_IDS_Immutability' ) ) { Smart_IDS_Immutability::instance()->scan_for_locks(); }
						break;
					case 'full_sweep':
						if ( class_exists( 'Smart_IDS_FIM' ) ) { Smart_IDS_FIM::instance()->run_full_scan(); }
						if ( class_exists( 'Smart_IDS_Active_Defense' ) ) { Smart_IDS_Active_Defense::instance()->scan_recent_files(); }
						if ( class_exists( 'Smart_IDS_Immutability' ) ) { Smart_IDS_Immutability::instance()->scan_for_locks(); }
						// Mark the umbrella scan as complete once all three are done.
						if ( class_exists( 'Smart_IDS_Scan_Status' ) ) {
							$f = Smart_IDS_Scan_Status::get( 'fim_scan' );
							$a = Smart_IDS_Scan_Status::get( 'active_defense' );
							$i = Smart_IDS_Scan_Status::get( 'immutability' );
							Smart_IDS_Scan_Status::complete( 'full_sweep', array(
								'fim'             => $f['summary'] ?? null,
								'active_defense'  => $a['summary'] ?? null,
								'immutability'    => $i['summary'] ?? null,
							) );
						}
						break;
					case 'targeted_scan':
						$this->run_targeted_scan( $file_path );
						break;
				}
			} catch ( Throwable $e ) {
				if ( class_exists( 'Smart_IDS_Scan_Status' ) ) {
					Smart_IDS_Scan_Status::fail( $scan_type, $e->getMessage() );
				}
			}
		}, 0 );

		return $response;
	}

	/**
	 * Targeted scan: runs FIM baseline check + ML + LLM on ONE specific file
	 * and updates Smart_IDS_Scan_Status so the Action Center progress UI
	 * shows step-by-step results. Final summary includes baseline status,
	 * ML scores, LLM verdict, and recommended action.
	 */
	private function run_targeted_scan( string $file_path ): void {
		$status = class_exists( 'Smart_IDS_Scan_Status' ) ? 'Smart_IDS_Scan_Status' : null;
		$report = array(
			'file'   => $file_path,
			'fim'    => null,
			'ml'     => null,
			'llm'    => null,
			'final'  => null,
		);

		// Step 1/3 — FIM baseline check (does the hash match what's recorded?)
		if ( $status ) { $status::step( 'targeted_scan', 'FIM baseline check', 0, 3, basename( $file_path ) ); }
		$content = (string) @file_get_contents( $file_path );
		$hash    = hash( 'sha256', $content );
		global $wpdb;
		$baseline = $wpdb->get_row( $wpdb->prepare(
			"SELECT expected_hash, last_checked FROM {$wpdb->prefix}sids_fim_hashes WHERE file_path = %s",
			$file_path
		) ); // phpcs:ignore
		if ( $baseline ) {
			$report['fim'] = array(
				'state'        => $baseline->expected_hash === $hash ? 'match' : 'drift',
				'expected'     => $baseline->expected_hash,
				'actual'       => $hash,
				'last_checked' => $baseline->last_checked,
			);
		} else {
			$report['fim'] = array( 'state' => 'unknown', 'actual' => $hash, 'note' => 'Not in baseline (file is new or non-PHP).' );
		}

		// Step 2/3 — ML
		if ( $status ) { $status::step( 'targeted_scan', 'ML scoring', 1, 3, basename( $file_path ) ); }
		$ml = Smart_IDS::instance()->get_ml_client();
		if ( $ml ) {
			$started = microtime( true );
			$result  = $ml->analyze( $file_path, $content );
			$latency = (int) round( ( microtime( true ) - $started ) * 1000 );
			if ( isset( $result['error'] ) ) {
				$report['ml'] = array( 'state' => 'error', 'error' => $result['error'], 'latency_ms' => $latency );
			} else {
				$class = $result['classification'] ?? array();
				$details = $class['ml_details'] ?? array();
				$rf = (float) ( $result['rf_score'] ?? $details['rf_score'] ?? 0.0 );
				$ng = (float) ( $result['ng_score'] ?? $details['ngram_score'] ?? 0.0 );
				$report['ml'] = array(
					'state'      => 'ok',
					'rf'         => $rf,
					'ng'         => $ng,
					'mean'       => ( $rf + $ng ) / 2.0,
					'latency_ms' => $latency,
					'features'   => $result['features'] ?? array(),
					'verdict'    => $class['verdict'] ?? '',
				);
			}
		} else {
			$report['ml'] = array( 'state' => 'unavailable' );
		}

		// Step 3/3 — LLM. Protected paths skip LLM by default to avoid leaking
		// AUTH_KEYS / DB creds. Admin can opt in via smart_ids_llm_analyze_protected.
		if ( $status ) { $status::step( 'targeted_scan', 'LLM verification', 2, 3, basename( $file_path ) ); }
		$llm = Smart_IDS::instance()->get_llm_client();
		$is_protected = Smart_IDS_Decision::is_protected_path( $file_path );
		$allow_protected_llm = (bool) get_option( 'smart_ids_llm_analyze_protected', false );
		if ( $llm && $llm->is_enabled() && ( ! $is_protected || $allow_protected_llm ) ) {
			$started = microtime( true );
			$llm_result = $llm->verify( $file_path, $is_protected && $allow_protected_llm );
			$llm_latency = (int) round( ( microtime( true ) - $started ) * 1000 );
			$report['llm'] = array(
				'state'      => 'ok',
				'verdict'    => $llm_result['verdict'] ?? 'uncertain',
				'reason'     => $llm_result['reason']  ?? '',
				'latency_ms' => $llm_latency,
				'provider'   => $llm->get_provider(),
				'model'      => $llm->get_model(),
				'protected_bypass' => $is_protected && $allow_protected_llm,
			);
		} else {
			$report['llm'] = array(
				'state' => 'skipped',
				'note'  => $is_protected
					? 'Protected path — LLM bypass NOT enabled (Settings → smart_ids_llm_analyze_protected).'
					: 'LLM disabled.',
			);
		}

		// Final synthesis — what the consolidated decision rule would do.
		if ( $report['ml']['state'] === 'ok' ) {
			$mock_result = array(
				'rf_score' => $report['ml']['rf'],
				'ng_score' => $report['ml']['ng'],
				'classification' => array( 'checks' => array() ),
			);
			$dec = Smart_IDS_Decision::evaluate( $mock_result );
			$report['final'] = array(
				'route'  => $dec['route'],
				'action' => $dec['action'],
				'mean'   => $dec['mean'],
				'gap'    => $dec['gap'],
				'protected' => Smart_IDS_Decision::is_protected_path( $file_path ),
			);
		}

		// Insert a forensic row so the admin can drill into XAI Forensics Lab.
		// status='manual_scan' is a NEW status that means: this row exists for
		// inspection only — NO quarantine/block action was performed against
		// the file. The Forensics page reads rf/ng/file_hash + features (from
		// the linked log event) just like for any other row.
		if ( $report['ml']['state'] === 'ok' ) {
			$wpdb->insert( $wpdb->prefix . 'sids_blocklist', array(
				'file_path'  => $file_path,
				'file_hash'  => $hash,
				'status'     => 'manual_scan',
				'rf_score'   => $report['ml']['rf'],
				'ng_score'   => $report['ml']['ng'],
				'decision'   => 'manual_' . ( $report['final']['route'] ?? 'targeted' ),
				'ip_address' => Smart_IDS_Utils::get_client_ip(),
			), array( '%s', '%s', '%s', '%f', '%f', '%s', '%s' ) ); // phpcs:ignore
			$bl_id = (int) $wpdb->insert_id;
			$report['bl_id'] = $bl_id;
			$report['forensics_url'] = add_query_arg(
				array( 'page' => 'smart-ids-forensics', 'id' => $bl_id ),
				admin_url( 'admin.php' )
			);
		}

		// Log it. The TARGETED_SCAN event carries the full ML feature vector
		// in details — this is what /forensics-detail will surface in the
		// radar / feature table for the manual_scan blocklist row.
		$wpdb->insert( $wpdb->prefix . 'sids_logs', array(
			'time'       => current_time( 'mysql' ),
			'event_type' => 'TARGETED_SCAN',
			'severity'   => 3,
			'details'    => wp_json_encode( $report ),
			'ip_address' => Smart_IDS_Utils::get_client_ip(),
		) ); // phpcs:ignore

		if ( $status ) {
			$status::complete( 'targeted_scan', $report );
		}

		$notif = Smart_IDS::instance()->get_notifications();
		if ( $notif ) {
			$final = is_array( $report['final'] ) ? ( $report['final']['action'] ?? 'n/a' ) : (string) ( $report['final'] ?? 'n/a' );
			$notif->notify_event(
				'targeted_scan',
				$file_path,
				__( 'Targeted File Scan completed', 'smart-ids' ),
				sprintf( __( "A Targeted File Scan (FIM + ML + LLM) finished.\n\nFile: %s\nRecommended action: %s\n\nFull report in the Action Center.", 'smart-ids' ), $file_path, $final )
			);
		}
	}

	/**
	 * Apply ML/LLM decision to a file record.
	 *
	 * @param array  $result   ML result array with rf_score, ng_score.
	 * @param string $file_path Absolute path.
	 * @param string $file_hash SHA-256.
	 * @param string $ip       Source IP.
	 * @param array  $extra    Extra metadata.
	 * @return array Decision summary.
	 */
	public function apply_decision( array $result, string $file_path, string $file_hash, string $ip = '', array $extra = array() ): array {
		$source = isset( $extra['source'] ) ? (string) $extra['source'] : 'rest';
		$out    = Smart_IDS_Decision::apply( $result, $file_path, $file_hash, $ip, $source );
		return array( 'action' => $out['final_action'] ?? 'pass', 'reason' => $out['route'] ?? '', 'bl_id' => $out['bl_id'] ?? 0 );
	}

	public function handle_async_scan( WP_REST_Request $request ): WP_REST_Response {
		$key = $request->get_header( 'X-Smart-IDS-Prepend-Key' );
		if ( $key !== get_option( 'smart_ids_ml_api_key', '' ) ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Unauthorized' ), 401 );
		}
		$params = $request->get_json_params();
		if ( empty( $params['file_path'] ) ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Missing parameters' ), 400 );
		}
		$file_path = sanitize_text_field( wp_unslash( $params['file_path'] ) );
		$ip        = isset( $params['ip'] ) ? sanitize_text_field( wp_unslash( $params['ip'] ) ) : '';
		$content   = isset( $params['file_content'] ) ? base64_decode( wp_unslash( $params['file_content'] ), true ) : '';
		if ( false === $content || '' === $content ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Missing or invalid file_content' ), 400 );
		}
		$file_hash = ! empty( $params['file_hash'] )
			? sanitize_text_field( wp_unslash( $params['file_hash'] ) )
			: hash( 'sha256', $content );
		$score       = isset( $params['score'] ) ? (int) $params['score'] : 0;
		$request_uri = isset( $params['request_uri'] ) ? sanitize_text_field( wp_unslash( $params['request_uri'] ) ) : '';

		global $wpdb;
		$pending_table = $wpdb->prefix . 'sids_pending_scans';
		$wpdb->insert( $pending_table, array(
			'file_path'   => $file_path,
			'file_hash'   => $file_hash,
			'request_ip'  => $ip,
			'request_uri' => $request_uri,
			'score'       => $score,
			'status'      => 'processing',
		), array( '%s', '%s', '%s', '%s', '%d', '%s' ) ); // phpcs:ignore
		$pending_id = (int) $wpdb->insert_id;

		$ml = Smart_IDS::instance()->get_ml_client();
		if ( ! $ml ) {
			$wpdb->update( $pending_table, array( 'status' => 'ml_unavailable' ), array( 'id' => $pending_id ) ); // phpcs:ignore
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'ML client unavailable' ), 500 );
		}

		$result = $ml->analyze( $file_path, $content );
		if ( isset( $result['error'] ) ) {
			$wpdb->update( $pending_table, array( 'status' => 'ml_error' ), array( 'id' => $pending_id ) ); // phpcs:ignore
			return new WP_REST_Response( array( 'status' => 'error', 'message' => $result['error'] ), 502 );
		}

		$out = Smart_IDS_Decision::apply( $result, $file_path, $file_hash, $ip, 'async' );

		$pending_status = $out['final_action'] ?? 'pass';
		$wpdb->update( $pending_table, array(
			'status'   => $pending_status,
			'route'    => $out['route'] ?? '',
			'rf_score' => $out['rf'] ?? 0.0,
			'ng_score' => $out['ng'] ?? 0.0,
		), array( 'id' => $pending_id ) ); // phpcs:ignore

		return new WP_REST_Response( array( 'status' => 'ok', 'decision' => array(
			'action' => $out['final_action'] ?? 'pass',
			'reason' => $out['route'] ?? '',
			'bl_id'  => $out['bl_id'] ?? 0,
		) ), 200 );
	}

	public function handle_review( WP_REST_Request $request ): WP_REST_Response {
		$params = $request->get_json_params();
		if ( ! is_array( $params ) ) {
			$params = $request->get_params();
		}
		$action = isset( $params['action'] ) ? sanitize_key( wp_unslash( $params['action'] ) ) : '';
		$token  = isset( $params['token'] ) ? sanitize_text_field( wp_unslash( $params['token'] ) ) : '';
		$id     = isset( $params['id'] ) ? (int) $params['id'] : 0;

		if ( ! in_array( $action, array( 'allow', 'block' ), true ) || ! $id || '' === $token ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Invalid request' ), 403 );
		}

		$notif = Smart_IDS::instance()->get_notifications();
		if ( ! $notif || 0 === $notif->consume_review_token( $id, $action, $token ) ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Invalid or expired token' ), 403 );
		}

		global $wpdb;
		$bl_table = $wpdb->prefix . 'sids_blocklist';
		$item     = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$bl_table} WHERE id = %d", $id ) ); // phpcs:ignore
		if ( ! $item ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Not found' ), 404 );
		}

		if ( 'allow' === $action ) {
			Smart_IDS_Quarantine::release( $item->file_path );
			$wpdb->update( $bl_table, array( 'status' => 'released', 'decision' => 'admin_allow' ), array( 'id' => $id ) ); // phpcs:ignore
			Smart_IDS_Decision::whitelist_verdict( $item->file_hash );
			$this->log_event( 'ADMIN_VERDICT', 3, array( 'action' => 'allow', 'file' => $item->file_path ), Smart_IDS_Utils::get_client_ip() );
		} else {
			$qpath = $item->file_path . '.smartids-quarantine';
			if ( file_exists( $qpath ) ) {
				@unlink( $qpath );
			}
			$wpdb->delete( $bl_table, array( 'id' => $id ) ); // phpcs:ignore
			$this->log_event( 'ADMIN_VERDICT', 7, array( 'action' => 'block', 'file' => $item->file_path ), Smart_IDS_Utils::get_client_ip() );
		}
		$this->sync_blocklist_flat();

		return new WP_REST_Response( array( 'status' => 'ok', 'action' => $action ), 200 );
	}

	public function handle_quarantine_release( WP_REST_Request $request ): WP_REST_Response {
		$id = (int) $request['id'];
		global $wpdb;
		$bl_table = $wpdb->prefix . 'sids_blocklist';
		$item     = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$bl_table} WHERE id = %d", $id ) ); // phpcs:ignore
		if ( ! $item ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Not found' ), 404 );
		}
		Smart_IDS_Quarantine::release( $item->file_path );
		$wpdb->update( $bl_table, array( 'status' => 'released', 'decision' => 'admin_release' ), array( 'id' => $id ) ); // phpcs:ignore
		Smart_IDS_Decision::whitelist_verdict( $item->file_hash );
		$this->sync_blocklist_flat();
		return new WP_REST_Response( array( 'status' => 'ok' ), 200 );
	}

	/**
	 * Confirm-block endpoint. Used when smart_ids_block_requires_confirm is
	 * on: the original file is still on disk and the admin has reviewed it.
	 * Run the real quarantine_file() now (stash shadow + unlink original),
	 * and flip the blocklist row to a confirmed status. Idempotent — if the
	 * shadow already exists we don't re-stash.
	 */
	public function handle_quarantine_confirm_block( WP_REST_Request $request ): WP_REST_Response {
		$id = (int) $request['id'];
		global $wpdb;
		$bl_table = $wpdb->prefix . 'sids_blocklist';
		$item     = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$bl_table} WHERE id = %d", $id ) ); // phpcs:ignore
		if ( ! $item ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Not found' ), 404 );
		}
		$shadow = $item->file_path . '.smartids-quarantine';
		if ( ! file_exists( $shadow ) ) {
			if ( ! file_exists( $item->file_path ) ) {
				return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Original file is gone — nothing to quarantine' ), 410 );
			}
			$ok = Smart_IDS_Quarantine::quarantine_file( $item->file_path, $item->file_hash );
			if ( ! $ok ) {
				return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Quarantine failed (protected path? unreadable?)' ), 500 );
			}
		}
		$wpdb->update( $bl_table, array( 'status' => 'quarantined', 'decision' => 'admin_confirm_block' ), array( 'id' => $id ) ); // phpcs:ignore
		$this->sync_blocklist_flat();
		return new WP_REST_Response( array( 'status' => 'ok' ), 200 );
	}

	public function handle_quarantine_purge( WP_REST_Request $request ): WP_REST_Response {
		$id = (int) $request['id'];
		global $wpdb;
		$bl_table = $wpdb->prefix . 'sids_blocklist';
		$item     = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$bl_table} WHERE id = %d", $id ) ); // phpcs:ignore
		if ( ! $item ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Not found' ), 404 );
		}
		$qpath = $item->file_path . '.smartids-quarantine';
		if ( file_exists( $qpath ) ) {
			@unlink( $qpath );
		}
		$wpdb->delete( $bl_table, array( 'id' => $id ) ); // phpcs:ignore
		$this->sync_blocklist_flat();
		return new WP_REST_Response( array( 'status' => 'ok' ), 200 );
	}

	private function update_verdict_cache( string $hash, string $verdict, float $score ): void {
		global $wpdb;
		$wpdb->replace( $wpdb->prefix . 'sids_verdict_cache', array( 'file_hash' => $hash, 'verdict' => $verdict, 'score' => $score ), array( '%s', '%s', '%f' ) ); // phpcs:ignore
		$this->sync_verdict_cache_flat();
	}

	public function handle_log( WP_REST_Request $request ): WP_REST_Response {
		$params = $request->get_json_params();
		if ( empty( $params['event_type'] ) ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Missing event_type' ), 400 );
		}
		$type     = sanitize_text_field( wp_unslash( $params['event_type'] ) );
		$severity = isset( $params['severity'] ) ? (int) $params['severity'] : 3;
		$details  = isset( $params['details'] ) && is_array( $params['details'] ) ? $params['details'] : array();
		$ip       = isset( $details['ip'] ) ? $details['ip'] : ( isset( $details['attacker_ip'] ) ? $details['attacker_ip'] : Smart_IDS_Utils::get_client_ip() );

		// Only accept logs containing the Prepend API key for safety
		$key = $request->get_header( 'X-Smart-IDS-Prepend-Key' );
		if ( $key !== get_option( 'smart_ids_ml_api_key', '' ) ) {
			return new WP_REST_Response( array( 'status' => 'error', 'message' => 'Unauthorized' ), 401 );
		}

		$this->log_event( $type, $severity, $details, $ip );
		return new WP_REST_Response( array( 'status' => 'ok' ), 200 );
	}

	private function sync_blocklist_flat(): void {
		// Delegate to the canonical writer in Smart_IDS_Interceptor so REST
		// callers (release / purge / report-data) use the same exclusion list
		// as the safety re-sync. The previous version of this method only
		// filtered `status != 'released'` and was repolluting blocklist.json
		// with manual_scan / protected_alert rows — those would 404 the home
		// page and create a chicken-and-egg with WP-Cron (the per-minute
		// resync can't fire if the prepend already 404'd /wp-cron.php).
		$interceptor = Smart_IDS::instance()->get_interceptor();
		if ( $interceptor && method_exists( $interceptor, 'sync_blocklist_json' ) ) {
			$interceptor->sync_blocklist_json();
		}
	}

	private function sync_verdict_cache_flat(): void {
		global $wpdb;
		$rows = $wpdb->get_results( "SELECT file_hash, verdict, score FROM {$wpdb->prefix}sids_verdict_cache" ); // phpcs:ignore
		$data = array();
		foreach ( $rows as $r ) {
			$data[ $r->file_hash ] = array( 'verdict' => $r->verdict, 'score' => (float) $r->score );
		}
		$this->atomic_json_write( WP_CONTENT_DIR . '/smart-ids-data/verdict_cache.json', $data );
	}

	private function atomic_json_write( string $path, array $data ): void {
		$dir = dirname( $path );
		if ( ! is_dir( $dir ) ) {
			wp_mkdir_p( $dir );
		}
		$tmp = $path . '.tmp.' . wp_rand();
		file_put_contents( $tmp, wp_json_encode( $data ), LOCK_EX );
		rename( $tmp, $path );
	}

	private function verify_hmac( int $id, string $token ): bool {
		$secret = wp_hash( 'smart_ids_review_secret' );
		$expected = hash_hmac( 'sha256', (string) $id, $secret );
		return hash_equals( $expected, $token );
	}

	private function log_event( string $type, int $severity, array $details, string $ip = '' ): void {
		global $wpdb;
		$wpdb->insert( $wpdb->prefix . 'sids_logs', array(
			'time'       => current_time( 'mysql' ),
			'event_type' => $type,
			'severity'   => $severity,
			'details'    => wp_json_encode( $details ),
			'ip_address' => $ip ?: Smart_IDS_Utils::get_client_ip(),
		) ); // phpcs:ignore
	}
}
