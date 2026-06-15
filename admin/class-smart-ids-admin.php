<?php
/**
 * Smart-IDS Admin UI Coordinator
 *
 * @package Smart_IDS
 * @since 1.0.0
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Smart_IDS_Admin {

	private static $instance = null;
	const MENU_SLUG      = 'smart-ids';
	const FORENSICS_SLUG = 'smart-ids-forensics';
	const REVIEW_SLUG    = 'smart-ids-review';
	const REPORT_SLUG    = 'smart-ids-report';
	const REQUIRED_CAP   = 'manage_options';

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	private function __construct() {}
	private function __clone() {}
	public function __wakeup() {}

	public function init(): void {
		add_action( 'admin_menu', array( $this, 'register_menu' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'admin_bar_menu', array( $this, 'admin_bar_badge' ), 100 );
		add_filter( 'submenu_file', array( $this, 'highlight_active_submenu' ) );
		add_action( 'admin_post_smart_ids_export_csv', array( $this, 'handle_export_csv' ) );
		add_action( 'admin_post_smart_ids_export_json', array( $this, 'handle_export_json' ) );
		add_action( 'admin_post_smart_ids_maintenance', array( $this, 'handle_maintenance' ) );
	}

	public function register_menu(): void {
		// Top-level menu — title carries an unread-pending bubble so admins
		// see "you have 3 things to review" without having to open the menu.
		$pending = $this->get_pending_review_count();
		$top_title = __( 'Smart-IDS', 'smart-ids' );
		if ( $pending > 0 ) {
			$top_title .= ' <span class="update-plugins count-' . $pending . '"><span class="plugin-count">' . esc_html( $pending ) . '</span></span>';
		}
		add_menu_page(
			__( 'Smart-IDS', 'smart-ids' ),
			$top_title,
			self::REQUIRED_CAP,
			self::MENU_SLUG,
			array( $this, 'render_main_page' ),
			'dashicons-shield-alt',
			60
		);

		// Submenus — descriptive labels with leading dashicons (rendered by
		// the .dashicons class via WP admin CSS). Each one tells you what
		// the page is FOR, not just which layer number it is.
		$items = array(
			array( ''        , 'dashicons-dashboard',         __( 'Dashboard',              'smart-ids' ) ),
			array( 'threats' , 'dashicons-warning',           __( 'Threats',                'smart-ids' )
			      . ( $pending > 0 ? ' <span class="awaiting-mod">' . esc_html( $pending ) . '</span>' : '' ) ),
			array( 'layer1'  , 'dashicons-shield',            __( 'Layer 1 — Files & WAF',  'smart-ids' ) ),
			array( 'layer2'  , 'dashicons-superhero-alt',     __( 'Layer 2 — Active Defense','smart-ids' ) ),
			array( 'layer3'  , 'dashicons-chart-line',        __( 'Layer 3 — AI Engine',    'smart-ids' ) ),
			array( 'settings', 'dashicons-admin-generic',     __( 'Settings',               'smart-ids' ) ),
			array( 'admin'   , 'dashicons-admin-tools',       __( 'Admin Tools',            'smart-ids' ) ),
		);
		foreach ( $items as $it ) {
			list( $tab, $icon, $label ) = $it;
			$slug   = '' === $tab ? self::MENU_SLUG : self::MENU_SLUG . '&tab=' . $tab;
			$label  = '<span class="dashicons ' . esc_attr( $icon ) . '" style="font-size:16px;width:18px;height:18px;vertical-align:middle;margin-right:4px"></span>' . $label;
			$cb     = '' === $tab ? array( $this, 'render_main_page' ) : '__return_null';
			add_submenu_page( self::MENU_SLUG, wp_strip_all_tags( $label ), $label, self::REQUIRED_CAP, $slug, $cb );
		}

		add_submenu_page( null, __( 'Smart-IDS Forensics',  'smart-ids' ), __( 'Smart-IDS Forensics',  'smart-ids' ), self::REQUIRED_CAP, self::FORENSICS_SLUG, array( $this, 'render_forensics_page' ) );
		add_submenu_page( null, __( 'Smart-IDS Review',     'smart-ids' ), __( 'Smart-IDS Review',     'smart-ids' ), self::REQUIRED_CAP, self::REVIEW_SLUG,    array( $this, 'render_review_landing' ) );
		add_submenu_page( null, __( 'Smart-IDS PFE Report', 'smart-ids' ), __( 'Smart-IDS PFE Report', 'smart-ids' ), self::REQUIRED_CAP, self::REPORT_SLUG,    array( $this, 'render_report_page' ) );
	}

	/**
	 * Highlight the correct submenu item when the URL carries a ?tab=…
	 * argument. WordPress's default highlighting only matches by `page`,
	 * so without this filter all our sub-tabs would highlight the parent
	 * Dashboard entry instead of the actual current tab.
	 */
	public function highlight_active_submenu( $submenu_file ) {
		if ( ! isset( $_GET['page'] ) || self::MENU_SLUG !== $_GET['page'] ) { // phpcs:ignore
			return $submenu_file;
		}
		$tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : ''; // phpcs:ignore
		if ( '' === $tab ) {
			return self::MENU_SLUG;
		}
		return self::MENU_SLUG . '&tab=' . $tab;
	}

	/**
	 * Count items the admin should still act on. Used by both the top-level
	 * menu bubble and the Threats submenu badge. Cheap aggregate query.
	 */
	private function get_pending_review_count(): int {
		global $wpdb;
		return (int) $wpdb->get_var(
			"SELECT COUNT(*) FROM {$wpdb->prefix}sids_blocklist
			  WHERE status IN ('quarantined','pending_block','pending_quarantine','llm_confirmed_malicious')"
		); // phpcs:ignore
	}

	public function render_main_page(): void {
		if ( ! current_user_can( self::REQUIRED_CAP ) ) {
			return;
		}
		$tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'overview'; // phpcs:ignore
		echo '<div class="wrap smart-ids-wrap">';
		echo '<h1>' . esc_html__( 'Smart-IDS', 'smart-ids' ) . '</h1>';
		$this->render_health_strip();
		$this->render_tab_nav( $tab );
		switch ( $tab ) {
			case 'threats':  $this->render_tab_threats();  break;
			case 'layer1':   $this->render_tab_layer1();   break;
			case 'layer2':   $this->render_tab_layer2();   break;
			case 'layer3':   $this->render_tab_layer3();   break;
			case 'settings': $this->render_tab_settings(); break;
			case 'admin':    $this->render_tab_admin();    break;
			case 'overview':
			default:         $this->render_tab_overview();
		}
		echo '</div>';
	}

	private function render_tab_nav( string $current ): void {
		$tabs = array(
			'overview' => __( 'Dashboard', 'smart-ids' ),
			'threats'  => __( 'Threats', 'smart-ids' ),
			'layer1'   => __( 'Layer 1', 'smart-ids' ),
			'layer2'   => __( 'Layer 2', 'smart-ids' ),
			'layer3'   => __( 'Layer 3', 'smart-ids' ),
			'settings' => __( 'Settings', 'smart-ids' ),
			'admin'    => __( 'Admin', 'smart-ids' ),
		);
		echo '<nav class="sids-tab-nav">';
		foreach ( $tabs as $slug => $label ) {
			$url   = add_query_arg( array( 'page' => self::MENU_SLUG, 'tab' => $slug ), admin_url( 'admin.php' ) );
			$class = ( $current === $slug ) ? 'active' : '';
			printf( '<a href="%s" class="%s">%s</a>', esc_url( $url ), esc_attr( $class ), esc_html( $label ) );
		}
		echo '</nav>';
	}

	private function render_health_strip(): void {
		// The 5 dots are rendered with state="loading" so the page paints instantly;
		// JS calls /health-strip on load and via Heartbeat to flip them to real state.
		$dots = array(
			'l0'     => __( 'L0 Interceptor', 'smart-ids' ),
			'ml'     => __( 'ML Engine', 'smart-ids' ),
			'llm'    => __( 'LLM', 'smart-ids' ),
			'fim'    => __( 'FIM', 'smart-ids' ),
			'alerts' => __( 'Alerts', 'smart-ids' ),
		);
		echo '<div class="sids-health-strip" data-sids-health-strip>';
		foreach ( $dots as $key => $label ) {
			printf(
				'<div class="sids-health-cell" data-sids-dot="%1$s" title="%2$s — loading">
					<span class="sids-dot loading"></span>
					<span class="sids-health-label">%2$s</span>
					<span class="sids-health-detail">…</span>
				</div>',
				esc_attr( $key ),
				esc_html( $label )
			);
		}
		$bell_url = add_query_arg( array( 'page' => self::MENU_SLUG, 'tab' => 'threats' ), admin_url( 'admin.php' ) );
		echo '<a class="sids-bell" href="' . esc_url( $bell_url ) . '" data-sids-bell title="' . esc_attr__( 'Pending reviews', 'smart-ids' ) . '">';
		echo '<span class="dashicons dashicons-bell"></span>';
		echo '<span class="sids-bell-badge" data-sids-bell-count style="display:none">0</span>';
		echo '</a>';
		echo '<span class="sids-health-clock" id="sids-live-clock">--</span>';
		echo '</div>';
	}

	private function render_tab_overview(): void {
		// ── 1. 24h stats (live, populated by JS from /dashboard-stats) ──
		echo '<div class="sids-grid" data-sids-dashboard-stats>';
		echo '<div class="sids-card t-critical"><div class="sids-card-value" data-stat="blocked">…</div><div class="sids-card-label">' . esc_html__( 'Attacks Blocked (24h)', 'smart-ids' ) . '</div></div>';
		echo '<div class="sids-card t-warn"><div class="sids-card-value" data-stat="quarantined">…</div><div class="sids-card-label">' . esc_html__( 'Files Quarantined (24h)', 'smart-ids' ) . '</div></div>';
		echo '<div class="sids-card t-success"><div class="sids-card-value" data-stat="ips_locked">…</div><div class="sids-card-label">' . esc_html__( 'IPs Locked', 'smart-ids' ) . '</div></div>';
		echo '</div>';

		// ── 1b. Action Required (live, populated by JS from /pending-reviews) ──
		echo '<div class="sids-section" data-sids-pending-reviews>';
		echo '<h3>' . esc_html__( '⚠️ Action Required', 'smart-ids' ) . ' <span class="sids-section-sub" data-sids-pending-count></span></h3>';
		echo '<p class="description">' . esc_html__( 'Files quarantined or staged for block. Inspect in XAI Forensics, release (restore the original), or purge (permanent delete).', 'smart-ids' ) . '</p>';
		echo '<table class="wp-list-table widefat striped sids-table sids-sortable">';
		echo '<thead><tr>';
		echo '<th>' . esc_html__( 'File', 'smart-ids' ) . '</th>';
		echo '<th>' . esc_html__( 'Status', 'smart-ids' ) . '</th>';
		echo '<th>' . esc_html__( 'Mean · RF / NG', 'smart-ids' ) . '</th>';
		echo '<th>' . esc_html__( 'Route', 'smart-ids' ) . '</th>';
		echo '<th>' . esc_html__( 'Detected', 'smart-ids' ) . '</th>';
		echo '<th>' . esc_html__( 'Options', 'smart-ids' ) . '</th>';
		echo '</tr></thead>';
		echo '<tbody><tr><td colspan="6"><em>' . esc_html__( 'Loading…', 'smart-ids' ) . '</em></td></tr></tbody>';
		echo '</table>';
		echo '</div>';

		// ── 1c. Live Activity Feed ──
		echo '<div class="sids-section" data-sids-activity-section>';
		echo '<div class="sids-section-header">';
		echo '<h3>' . esc_html__( 'Live Activity', 'smart-ids' ) . ' <span class="sids-section-sub" data-sids-feed-count></span></h3>';
		echo '<div class="sids-feed-controls">';
		echo '<button type="button" class="sids-icon-btn" data-sids-feed-pause title="' . esc_attr__( 'Pause auto-refresh while you read', 'smart-ids' ) . '">⏸</button>';
		echo '<button type="button" class="sids-icon-btn" data-sids-feed-refresh title="' . esc_attr__( 'Refresh now', 'smart-ids' ) . '">⟳</button>';
		echo '</div>';
		echo '</div>';
		echo '<div class="sids-feed-chipbar" data-sids-feed-chipbar>';
		$feed_cats = array(
			''             => __( 'Threats only', 'smart-ids' ),
			'all'          => __( 'All', 'smart-ids' ),
			'waf'          => 'WAF',
			'brute'        => __( 'Brute force', 'smart-ids' ),
			'layer0'       => 'Layer 0',
			'fim'          => 'FIM',
			'immutability' => __( 'Immutability', 'smart-ids' ),
			'upload'       => __( 'Upload', 'smart-ids' ),
			'deception'    => 'C2',
			'llm'          => 'LLM',
		);
		foreach ( $feed_cats as $val => $label ) {
			$active = ( '' === $val ) ? ' sids-chip-active' : '';
			echo '<button type="button" class="sids-chip' . esc_attr( $active ) . '" data-sids-feed-cat="' . esc_attr( $val ) . '">' . esc_html( $label ) . '</button>';
		}
		echo '</div>';
		echo '<ul class="sids-activity-feed" data-sids-activity-feed><li><em>' . esc_html__( 'Loading…', 'smart-ids' ) . '</em></li></ul>';
		echo '</div>';

		// ── 2. The Action Center (live, instrumented progress) ──
		echo '<div class="sids-section sids-action-center" data-sids-action-center>';
		echo '<div class="sids-section-header">';
		echo '<h3>⚡ ' . esc_html__( 'Action Center', 'smart-ids' ) . '</h3>';
		echo '<span class="sids-section-sub">' . esc_html__( 'On-demand scanners with live progress', 'smart-ids' ) . '</span>';
		echo '</div>';

		echo '<div class="sids-action-controls">';
		echo '<select id="sids-scan-type" class="sids-scan-select">';
		echo '<option value="full_sweep">' . esc_html__( 'Full System Sweep', 'smart-ids' ) . '</option>';
		echo '<option value="fim_scan">' . esc_html__( 'FIM Deep Scan', 'smart-ids' ) . '</option>';
		echo '<option value="active_defense">' . esc_html__( 'Active Defense Sweep', 'smart-ids' ) . '</option>';
		echo '<option value="immutability">' . esc_html__( 'Immutability Check', 'smart-ids' ) . '</option>';
		echo '<option value="targeted_scan">' . esc_html__( 'Targeted File Scan (FIM + ML + LLM)', 'smart-ids' ) . '</option>';
		echo '</select>';
		echo '<button id="sids-run-scan" class="sids-btn-primary">⚡ ' . esc_html__( 'RUN SCAN', 'smart-ids' ) . '</button>';
		echo '</div>';

		// Targeted-scan UI: revealed when "Targeted File Scan" is picked. Two
		// input methods — typed path on the left, expandable directory tree
		// from ABSPATH on the right. Either populates the path field; RUN SCAN
		// then dispatches to /scan/trigger with scan_type=targeted_scan.
		echo '<div class="sids-targeted-picker" data-sids-targeted-picker hidden>';
		echo '<div class="sids-targeted-grid">';

		// Direct path box
		echo '<div class="sids-targeted-col">';
		echo '<label class="sids-targeted-label">' . esc_html__( 'Direct path', 'smart-ids' ) . '</label>';
		echo '<input type="text" class="sids-targeted-input" data-sids-targeted-path placeholder="' . esc_attr( ABSPATH . 'wp-content/plugins/...' ) . '">';
		echo '<p class="description">' . esc_html__( 'Absolute path under', 'smart-ids' ) . ' <code>' . esc_html( ABSPATH ) . '</code></p>';
		echo '</div>';

		// Tree browser
		echo '<div class="sids-targeted-col">';
		echo '<label class="sids-targeted-label">' . esc_html__( 'Or browse the site tree', 'smart-ids' ) . '</label>';
		echo '<div class="sids-targeted-tree" data-sids-fs-tree data-sids-fs-root="' . esc_attr( rtrim( ABSPATH, '/' ) ) . '">';
		echo '<div class="sids-fs-loading"><em>' . esc_html__( 'Loading tree…', 'smart-ids' ) . '</em></div>';
		echo '</div>';
		echo '<p class="description">' . esc_html__( 'Click a folder to expand; click a PHP file to select it.', 'smart-ids' ) . '</p>';
		echo '</div>';

		echo '</div>'; // grid
		echo '</div>'; // picker

		echo '<div class="sids-scan-progress" data-sids-scan-progress hidden>';
		echo '<div class="sids-scan-progress-head">';
		echo '<span class="sids-scan-state" data-sids-scan-state>queued</span>';
		echo '<span class="sids-scan-step" data-sids-scan-step>—</span>';
		echo '<span class="sids-scan-percent" data-sids-scan-percent>0%</span>';
		echo '</div>';
		echo '<div class="sids-scan-bar"><span data-sids-scan-bar style="width:0%"></span></div>';
		echo '<div class="sids-scan-current"><span class="sids-scan-current-label">' . esc_html__( 'Current:', 'smart-ids' ) . '</span> <code class="sids-code" data-sids-scan-current>—</code></div>';
		echo '<pre class="sids-terminal" data-sids-scan-console></pre>';
		echo '<div class="sids-scan-summary" data-sids-scan-summary hidden></div>';
		echo '</div>';
		echo '</div>';

		// ── 3. God's Eye Log (Priority View — live) ──
		// Shows the system's committed threat queue: files that have actually
		// been quarantined or are staged for block. Distinct from Action
		// Required above (which also includes pending_quarantine items still
		// awaiting an admin decision). Rendered by JS from /pending-reviews
		// with scope=priority so the data refreshes on every heartbeat tick.
		echo '<div class="sids-section" data-sids-godseye>';
		echo '<div class="sids-section-header">';
		echo '<h3>' . esc_html__( "God's Eye Log — Priority View", 'smart-ids' ) . ' <span class="sids-section-sub" data-sids-godseye-count></span></h3>';
		echo '<span class="sids-section-sub">' . esc_html__( 'Confirmed threats — quarantined or staged for block.', 'smart-ids' ) . '</span>';
		echo '</div>';
		echo '<table class="wp-list-table widefat striped sids-table sids-sortable">';
		echo '<thead><tr>';
		echo '<th>' . esc_html__( 'File', 'smart-ids' ) . '</th>';
		echo '<th>' . esc_html__( 'Status', 'smart-ids' ) . '</th>';
		echo '<th>' . esc_html__( 'Mean · RF / NG', 'smart-ids' ) . '</th>';
		echo '<th>' . esc_html__( 'Decision', 'smart-ids' ) . '</th>';
		echo '<th>' . esc_html__( 'Source IP', 'smart-ids' ) . '</th>';
		echo '<th>' . esc_html__( 'Detected', 'smart-ids' ) . '</th>';
		echo '<th>' . esc_html__( 'Options', 'smart-ids' ) . '</th>';
		echo '</tr></thead>';
		echo '<tbody><tr><td colspan="7"><em>' . esc_html__( 'Loading…', 'smart-ids' ) . '</em></td></tr></tbody>';
		echo '</table>';
		echo '</div>';

		// ── 4. Threat Map Placeholder ──
		// Chart.js with responsive:true ignores inline height on the <canvas>
		// and uses its parent's height. Wrap in a fixed-height container.
		echo '<div class="sids-section">';
		echo '<h3>' . esc_html__( 'Threat Map', 'smart-ids' ) . '</h3>';
		echo '<div class="sids-threat-map-wrap"><canvas id="sids-threat-map"></canvas></div>';
		echo '</div>';
	}

	private function render_tab_threats(): void {
		$categories = array(
			''           => __( 'All', 'smart-ids' ),
			'waf'        => __( 'WAF', 'smart-ids' ),
			'brute'      => __( 'Brute Force', 'smart-ids' ),
			'honeytoken' => __( 'Honey Token', 'smart-ids' ),
			'layer0'     => __( 'Layer 0', 'smart-ids' ),
			'fim'        => __( 'FIM / Modified Files', 'smart-ids' ),
			'deception'  => __( 'Deception', 'smart-ids' ),
			'llm'        => __( 'LLM', 'smart-ids' ),
		);
		$ranges = array(
			'1h'  => __( '1 hour', 'smart-ids' ),
			'24h' => __( '24 hours', 'smart-ids' ),
			'7d'  => __( '7 days', 'smart-ids' ),
			'30d' => __( '30 days', 'smart-ids' ),
			''    => __( 'All time', 'smart-ids' ),
		);

		echo '<div class="sids-section">';
		echo '<h3>' . esc_html__( 'All Threats (cross-layer)', 'smart-ids' ) . '</h3>';

		echo '<div class="sids-filters" data-sids-threat-filters>';
		echo '<div class="sids-filter-row">';
		echo '<span class="sids-filter-label">' . esc_html__( 'Category', 'smart-ids' ) . '</span>';
		foreach ( $categories as $slug => $label ) {
			$active = '' === $slug ? ' active' : '';
			printf( '<button type="button" class="sids-chip%s" data-filter="category" data-value="%s">%s</button>', esc_attr( $active ), esc_attr( $slug ), esc_html( $label ) );
		}
		echo '</div>';

		echo '<div class="sids-filter-row">';
		echo '<span class="sids-filter-label">' . esc_html__( 'Window', 'smart-ids' ) . '</span>';
		foreach ( $ranges as $slug => $label ) {
			$active = '7d' === $slug ? ' active' : '';
			printf( '<button type="button" class="sids-chip%s" data-filter="range" data-value="%s">%s</button>', esc_attr( $active ), esc_attr( $slug ), esc_html( $label ) );
		}
		echo '</div>';

		echo '<div class="sids-filter-row">';
		echo '<span class="sids-filter-label">' . esc_html__( 'IP', 'smart-ids' ) . '</span>';
		echo '<input type="text" class="sids-filter-input" data-filter="ip" placeholder="' . esc_attr__( 'e.g. 89.234.…', 'smart-ids' ) . '" />';
		echo '<button type="button" class="button sids-filter-clear" data-filter="clear">' . esc_html__( 'Clear', 'smart-ids' ) . '</button>';
		echo '<span class="sids-filter-count" data-sids-threat-count></span>';
		echo '</div>';
		echo '</div>';

		echo '<div data-sids-threats-table>';
		echo '<table class="wp-list-table widefat striped sids-table">';
		echo '<thead><tr>'
			. '<th>' . esc_html__( 'Time', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Type', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'IP', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'File', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Summary', 'smart-ids' ) . '</th>'
			. '<th data-sids-no-sort>' . esc_html__( 'Options', 'smart-ids' ) . '</th>'
			. '</tr></thead>';
		echo '<tbody><tr><td colspan="6"><em>' . esc_html__( 'Loading…', 'smart-ids' ) . '</em></td></tr></tbody>';
		echo '</table>';
		echo '</div>';
		echo '</div>';

		$this->render_drawer_shell();
	}

	private function render_drawer_shell(): void {
		echo '<div class="sids-drawer-overlay" data-sids-drawer-overlay hidden></div>';
		echo '<aside class="sids-drawer" data-sids-drawer hidden aria-hidden="true" role="dialog" aria-label="Threat details">';
		echo '<header class="sids-drawer-header">';
		echo '<div>';
		echo '<div class="sids-drawer-event" data-sids-drawer-event>—</div>';
		echo '<div class="sids-drawer-meta" data-sids-drawer-meta>—</div>';
		echo '</div>';
		echo '<button type="button" class="sids-drawer-close" data-sids-drawer-close aria-label="Close">×</button>';
		echo '</header>';
		echo '<section class="sids-drawer-body" data-sids-drawer-body>';
		echo '<div class="sids-drawer-loading"><em>' . esc_html__( 'Loading details…', 'smart-ids' ) . '</em></div>';
		echo '</section>';
		echo '</aside>';
	}

	public function render_review_landing(): void {
		if ( ! current_user_can( self::REQUIRED_CAP ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'smart-ids' ) );
		}
		$id     = isset( $_GET['id'] ) ? (int) $_GET['id'] : 0; // phpcs:ignore
		$action = isset( $_GET['action'] ) ? sanitize_key( wp_unslash( $_GET['action'] ) ) : ''; // phpcs:ignore
		$token  = isset( $_GET['token'] ) ? sanitize_text_field( wp_unslash( $_GET['token'] ) ) : ''; // phpcs:ignore

		echo '<div class="wrap smart-ids-wrap">';
		echo '<h1>' . esc_html__( 'Smart-IDS — Review Decision', 'smart-ids' ) . '</h1>';
		$this->render_health_strip();

		if ( ! $id || ! in_array( $action, array( 'allow', 'block' ), true ) || '' === $token ) {
			echo '<div class="sids-section"><p>' . esc_html__( 'Invalid review link. Please use the dashboard.', 'smart-ids' ) . '</p></div></div>';
			return;
		}

		global $wpdb;
		$bl_table = $wpdb->prefix . 'sids_blocklist';
		$item     = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$bl_table} WHERE id = %d", $id ) ); // phpcs:ignore
		if ( ! $item ) {
			echo '<div class="sids-section"><p>' . esc_html__( 'Record not found.', 'smart-ids' ) . '</p></div></div>';
			return;
		}

		$notif_table = $wpdb->prefix . 'sids_notifications';
		$row = $wpdb->get_row( $wpdb->prepare(
			"SELECT * FROM {$notif_table} WHERE bl_id = %d AND action = %s AND token = %s",
			$id, $action, $token
		) ); // phpcs:ignore

		// State machine: invalid | used | expired | valid
		$now_utc = current_time( 'mysql', true );
		$state   = 'invalid';
		if ( $row ) {
			if ( null !== $row->used_at ) {
				$state = 'used';
			} elseif ( $row->expires_at <= $now_utc ) {
				$state = 'expired';
			} else {
				$state = 'valid';
			}
		}

		$forensics_url = add_query_arg( array( 'page' => self::FORENSICS_SLUG, 'id' => $id ), admin_url( 'admin.php' ) );

		echo '<div class="sids-section sids-review-card">';
		echo '<h3>' . esc_html( sprintf( __( 'Requested action: %s', 'smart-ids' ), strtoupper( $action ) ) ) . '</h3>';
		echo '<table class="wp-list-table widefat striped sids-table" style="margin-bottom:18px">';
		echo '<tr><th style="width:160px">' . esc_html__( 'File', 'smart-ids' ) . '</th><td><code class="sids-code">' . esc_html( $item->file_path ) . '</code></td></tr>';
		echo '<tr><th>' . esc_html__( 'RF / NG', 'smart-ids' ) . '</th><td>' . esc_html( number_format( (float) $item->rf_score, 4 ) ) . ' / ' . esc_html( number_format( (float) $item->ng_score, 4 ) ) . '</td></tr>';
		echo '<tr><th>' . esc_html__( 'Decision route', 'smart-ids' ) . '</th><td><code class="sids-code">' . esc_html( $item->decision ) . '</code></td></tr>';
		echo '<tr><th>' . esc_html__( 'Current status', 'smart-ids' ) . '</th><td>' . esc_html( $item->status ) . '</td></tr>';
		if ( $row ) {
			echo '<tr><th>' . esc_html__( 'Link expires', 'smart-ids' ) . '</th><td>' . esc_html( $row->expires_at ) . ' UTC</td></tr>';
		}
		echo '</table>';

		switch ( $state ) {
			case 'valid':
				$confirm_url = wp_nonce_url(
					add_query_arg( array(
						'page'   => self::REVIEW_SLUG,
						'id'     => $id,
						'action' => $action,
						'token'  => $token,
						'do'     => 'confirm',
					), admin_url( 'admin.php' ) ),
					'smart_ids_review_' . $id,
					'_sids_review_nonce'
				);
				if ( isset( $_GET['do'] ) && 'confirm' === sanitize_key( wp_unslash( $_GET['do'] ) ) ) { // phpcs:ignore
					$nonce_ok = isset( $_GET['_sids_review_nonce'] ) && wp_verify_nonce( wp_unslash( $_GET['_sids_review_nonce'] ), 'smart_ids_review_' . $id ); // phpcs:ignore
					if ( ! $nonce_ok ) {
						echo '<p class="sids-review-error">' . esc_html__( 'Nonce check failed — submit the form again from this page.', 'smart-ids' ) . '</p>';
					} else {
						$response = wp_remote_post(
							rest_url( 'smart-ids/v1/review' ),
							array(
								'body'    => wp_json_encode( array( 'id' => $id, 'action' => $action, 'token' => $token ) ),
								'headers' => array( 'Content-Type' => 'application/json', 'X-WP-Nonce' => wp_create_nonce( 'wp_rest' ) ),
								'cookies' => $_COOKIE,
								'timeout' => 10,
							)
						);
						if ( is_wp_error( $response ) || 200 !== wp_remote_retrieve_response_code( $response ) ) {
							$body = is_wp_error( $response ) ? $response->get_error_message() : wp_remote_retrieve_body( $response );
							echo '<p class="sids-review-error">' . esc_html( sprintf( __( 'Failed: %s', 'smart-ids' ), $body ) ) . '</p>';
						} else {
							echo '<p class="sids-review-success">' . esc_html__( 'Action confirmed and applied.', 'smart-ids' ) . '</p>';
							echo '<p><a class="button" href="' . esc_url( $forensics_url ) . '">' . esc_html__( 'View full forensics', 'smart-ids' ) . '</a></p>';
							echo '</div></div>';
							return;
						}
					}
				}
				echo '<p>' . esc_html__( 'This link is valid and unused. Confirm to apply the action.', 'smart-ids' ) . '</p>';
				echo '<p>';
				echo '<a class="sids-btn-primary" href="' . esc_url( $confirm_url ) . '">' . esc_html( sprintf( __( 'Confirm %s', 'smart-ids' ), strtoupper( $action ) ) ) . '</a> ';
				echo '<a class="button" href="' . esc_url( $forensics_url ) . '">' . esc_html__( 'View full forensics', 'smart-ids' ) . '</a>';
				echo '</p>';
				break;

			case 'used':
				echo '<p class="sids-review-info">' . esc_html( sprintf( __( 'This action was already applied at %s UTC.', 'smart-ids' ), $row->used_at ) ) . '</p>';
				echo '<p><a class="button" href="' . esc_url( $forensics_url ) . '">' . esc_html__( 'View full forensics', 'smart-ids' ) . '</a></p>';
				break;

			case 'expired':
				echo '<p class="sids-review-warn">' . esc_html( sprintf( __( 'This link expired on %s UTC. The file is still in quarantine — review in the dashboard.', 'smart-ids' ), $row->expires_at ) ) . '</p>';
				echo '<p><a class="button" href="' . esc_url( $forensics_url ) . '">' . esc_html__( 'View full forensics', 'smart-ids' ) . '</a></p>';
				break;

			case 'invalid':
			default:
				echo '<p class="sids-review-error">' . esc_html__( 'Token signature mismatch. Possible tampering — please use the dashboard instead.', 'smart-ids' ) . '</p>';
				echo '<p><a class="button" href="' . esc_url( $forensics_url ) . '">' . esc_html__( 'View full forensics', 'smart-ids' ) . '</a></p>';
				break;
		}
		echo '</div>';
		echo '</div>';
	}

	public function render_report_page(): void {
		if ( ! current_user_can( self::REQUIRED_CAP ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'smart-ids' ) );
		}
		$days = isset( $_GET['days'] ) ? max( 1, min( 365, (int) $_GET['days'] ) ) : 30; // phpcs:ignore
		?>
<!DOCTYPE html>
<html <?php language_attributes(); ?>>
<head>
	<meta charset="<?php bloginfo( 'charset' ); ?>" />
	<meta name="viewport" content="width=device-width, initial-scale=1" />
	<title><?php esc_html_e( 'Smart-IDS — PFE Defense Report', 'smart-ids' ); ?></title>
	<style>
		* { box-sizing: border-box; }
		body { background: #f1f5f9; color: #0f172a; font-family: 'Inter', -apple-system, sans-serif; margin: 0; padding: 32px 0; }
		.sids-report { max-width: 980px; margin: 0 auto; background: #fff; padding: 56px 64px; box-shadow: 0 4px 24px rgba(0,0,0,0.06); }
		.sids-report h1, .sids-report h2, .sids-report h3 { color: #0f172a; }
		.sids-cover { border-bottom: 4px solid #06b6d4; padding-bottom: 28px; margin-bottom: 36px; }
		.sids-cover-eyebrow { color: #06b6d4; font-weight: 700; letter-spacing: 0.16em; font-size: 11px; text-transform: uppercase; margin-bottom: 8px; }
		.sids-cover h1 { font-size: 36px; margin: 0 0 12px; font-weight: 800; letter-spacing: -0.02em; }
		.sids-cover-meta { color: #475569; font-size: 13px; display: flex; gap: 22px; flex-wrap: wrap; }
		.sids-cover-meta span strong { color: #0f172a; }
		.sids-section { margin: 36px 0; page-break-inside: avoid; }
		.sids-section h2 { font-size: 18px; border-left: 4px solid #06b6d4; padding-left: 12px; margin: 0 0 18px; }
		.sids-totals { display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin-bottom: 24px; }
		.sids-total-card { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 16px; }
		.sids-total-card .v { font-size: 26px; font-weight: 800; color: #0f172a; font-variant-numeric: tabular-nums; }
		.sids-total-card .l { font-size: 10px; text-transform: uppercase; color: #64748b; letter-spacing: 0.06em; margin-top: 4px; font-weight: 600; }
		.sids-chart-wrap { position: relative; height: 240px; margin: 12px 0 4px; }
		.sids-chart-wrap.tall { height: 320px; }
		.sids-grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 24px; }
		.sids-grid-2 .sids-chart-wrap { height: 220px; }
		.sids-table { width: 100%; border-collapse: collapse; font-size: 12px; }
		.sids-table th { text-align: left; padding: 8px 10px; background: #f8fafc; border-bottom: 1px solid #e2e8f0; color: #64748b; font-size: 10px; text-transform: uppercase; letter-spacing: 0.06em; }
		.sids-table td { padding: 8px 10px; border-bottom: 1px solid #f1f5f9; }
		.sids-table tr:last-child td { border-bottom: none; }
		.sids-disclosure { background: #fefce8; border: 1px solid #facc15; border-radius: 8px; padding: 14px 18px; color: #713f12; font-size: 12px; line-height: 1.55; }
		.sids-disclosure strong { color: #713f12; }
		.sids-footer { color: #94a3b8; font-size: 10px; text-align: center; margin-top: 48px; padding-top: 18px; border-top: 1px solid #e2e8f0; }
		.sids-no-print { background: #0f172a; color: #fff; padding: 12px 18px; margin-bottom: 24px; border-radius: 8px; display: flex; justify-content: space-between; align-items: center; gap: 16px; }
		.sids-no-print button { background: #06b6d4; color: #001018; border: none; padding: 8px 16px; border-radius: 6px; font-weight: 700; cursor: pointer; }
		.sids-rule-summary { font-size: 11px; color: #64748b; font-family: ui-monospace, monospace; line-height: 1.6; background: #f8fafc; border-radius: 6px; padding: 10px 12px; margin-top: 8px; }
		@media print {
			body { background: #fff; padding: 0; }
			.sids-report { box-shadow: none; max-width: none; padding: 28px 32px; }
			.sids-no-print { display: none !important; }
			.sids-section { page-break-inside: avoid; }
			.sids-cover { page-break-after: avoid; }
		}
	</style>
</head>
<body>
<div class="sids-report" data-sids-report data-days="<?php echo esc_attr( $days ); ?>">

	<div class="sids-no-print">
		<div>
			<strong><?php esc_html_e( 'Browser → File → Print → Save as PDF', 'smart-ids' ); ?></strong>
			<span style="opacity:0.7"> · <?php esc_html_e( 'Or press Cmd/Ctrl + P', 'smart-ids' ); ?></span>
		</div>
		<button type="button" onclick="window.print()"><?php esc_html_e( 'Print / Save as PDF', 'smart-ids' ); ?></button>
	</div>

	<div class="sids-cover">
		<div class="sids-cover-eyebrow"><?php esc_html_e( 'Smart-IDS · PFE Defense Report', 'smart-ids' ); ?></div>
		<h1 data-sids-report-title><?php esc_html_e( 'Generating report…', 'smart-ids' ); ?></h1>
		<div class="sids-cover-meta">
			<span><?php esc_html_e( 'Site:', 'smart-ids' ); ?> <strong data-sids-report-site>—</strong></span>
			<span><?php esc_html_e( 'Window:', 'smart-ids' ); ?> <strong data-sids-report-window><?php echo esc_html( $days ); ?> <?php esc_html_e( 'days', 'smart-ids' ); ?></strong></span>
			<span><?php esc_html_e( 'Generated:', 'smart-ids' ); ?> <strong data-sids-report-generated>—</strong></span>
			<span><?php esc_html_e( 'Plugin:', 'smart-ids' ); ?> <strong data-sids-report-version>—</strong></span>
		</div>
	</div>

	<div class="sids-section">
		<h2><?php esc_html_e( 'Executive summary', 'smart-ids' ); ?></h2>
		<div class="sids-totals">
			<div class="sids-total-card"><div class="v" data-totals="attacks_blocked">—</div><div class="l"><?php esc_html_e( 'Attacks blocked', 'smart-ids' ); ?></div></div>
			<div class="sids-total-card"><div class="v" data-totals="files_quarantined">—</div><div class="l"><?php esc_html_e( 'Files quarantined', 'smart-ids' ); ?></div></div>
			<div class="sids-total-card"><div class="v" data-totals="files_blocked">—</div><div class="l"><?php esc_html_e( 'Files blocked', 'smart-ids' ); ?></div></div>
			<div class="sids-total-card"><div class="v" data-totals="unique_attacker_ips">—</div><div class="l"><?php esc_html_e( 'Unique attacker IPs', 'smart-ids' ); ?></div></div>
			<div class="sids-total-card"><div class="v" data-totals="ips_in_jail">—</div><div class="l"><?php esc_html_e( 'IPs currently in jail', 'smart-ids' ); ?></div></div>
		</div>
	</div>

	<div class="sids-section">
		<h2><?php esc_html_e( 'Daily attack timeline', 'smart-ids' ); ?></h2>
		<div class="sids-chart-wrap tall"><canvas data-sids-report-chart="timeline"></canvas></div>
	</div>

	<div class="sids-section sids-grid-2">
		<div>
			<h2><?php esc_html_e( 'Attacks by type', 'smart-ids' ); ?></h2>
			<div class="sids-chart-wrap"><canvas data-sids-report-chart="attacks-by-type"></canvas></div>
		</div>
		<div>
			<h2><?php esc_html_e( 'Detection by layer / route', 'smart-ids' ); ?></h2>
			<div class="sids-chart-wrap"><canvas data-sids-report-chart="detection-breakdown"></canvas></div>
		</div>
	</div>

	<div class="sids-section sids-grid-2">
		<div>
			<h2><?php esc_html_e( 'Layer 0 score distribution', 'smart-ids' ); ?></h2>
			<div class="sids-chart-wrap"><canvas data-sids-report-chart="layer0-buckets"></canvas></div>
		</div>
		<div>
			<h2><?php esc_html_e( 'LLM verdict distribution', 'smart-ids' ); ?></h2>
			<div class="sids-chart-wrap"><canvas data-sids-report-chart="llm-verdicts"></canvas></div>
		</div>
	</div>

	<div class="sids-section">
		<h2><?php esc_html_e( 'Top attacker IPs', 'smart-ids' ); ?></h2>
		<table class="sids-table">
			<thead><tr><th><?php esc_html_e( 'Rank', 'smart-ids' ); ?></th><th><?php esc_html_e( 'IP Address', 'smart-ids' ); ?></th><th><?php esc_html_e( 'Events', 'smart-ids' ); ?></th></tr></thead>
			<tbody data-sids-report-top-ips><tr><td colspan="3"><em><?php esc_html_e( 'Loading…', 'smart-ids' ); ?></em></td></tr></tbody>
		</table>
	</div>

	<div class="sids-section">
		<h2><?php esc_html_e( 'Model metrics', 'smart-ids' ); ?></h2>
		<table class="sids-table">
			<thead><tr><th><?php esc_html_e( 'Model', 'smart-ids' ); ?></th><th><?php esc_html_e( 'Metric', 'smart-ids' ); ?></th><th><?php esc_html_e( 'Notes', 'smart-ids' ); ?></th></tr></thead>
			<tbody data-sids-report-model><tr><td colspan="3"><em><?php esc_html_e( 'Loading…', 'smart-ids' ); ?></em></td></tr></tbody>
		</table>
		<div class="sids-disclosure">
			<strong><?php esc_html_e( 'Honesty disclaimer:', 'smart-ids' ); ?></strong>
			<?php esc_html_e( 'Numbers in this section are training-set accuracy on the labeled corpus used during model fitting. They are not production accuracy — that varies by site traffic, attack mix, and admin-labeled corrections. The ensemble (0.6 RF + 0.4 N-gram) plus chain detector and LLM tiebreaker is what determines real-world verdicts; see Decision Rule in the Settings page.', 'smart-ids' ); ?>
		</div>
	</div>

	<div class="sids-section">
		<h2><?php esc_html_e( 'System state', 'smart-ids' ); ?></h2>
		<table class="sids-table">
			<tbody data-sids-report-system><tr><td colspan="2"><em><?php esc_html_e( 'Loading…', 'smart-ids' ); ?></em></td></tr></tbody>
		</table>
	</div>

	<div class="sids-section">
		<h2><?php esc_html_e( 'Locked decision rule (for reference)', 'smart-ids' ); ?></h2>
		<div class="sids-rule-summary">
chain detector match                                  → BLOCK<br>
RF ≥ 0.85 AND NG ≥ 0.85                              → BLOCK<br>
mean(RF, NG) ≥ 0.85 AND |RF − NG| ≤ 0.10             → BLOCK<br>
mean(RF, NG) ≥ 0.60 (else)                           → QUARANTINE + LLM<br>
mean(RF, NG) &lt; 0.60                                → PASS + cache<br>
<br>
<?php esc_html_e( 'mean(RF, NG) = (RF + NG) / 2. Final ensemble score = 0.6 × Random Forest + 0.4 × N-gram TF-IDF.', 'smart-ids' ); ?>
		</div>
	</div>

	<div class="sids-footer">
		Smart-IDS · <span data-sids-report-version-footer>—</span> · <?php esc_html_e( 'A 5-layer hybrid intrusion detection system for WordPress (PFE).', 'smart-ids' ); ?>
	</div>
</div>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
<script>
window.SIDS_REPORT_REST = '<?php echo esc_url_raw( rest_url( 'smart-ids/v1/report-data' ) ); ?>';
window.SIDS_REPORT_NONCE = '<?php echo esc_attr( wp_create_nonce( 'wp_rest' ) ); ?>';
window.SIDS_REPORT_DAYS = <?php echo (int) $days; ?>;
</script>
<script src="<?php echo esc_url( plugin_dir_url( __FILE__ ) . 'assets/smart-ids-report.js?v=' . SMART_IDS_VERSION ); ?>"></script>
</body>
</html>
		<?php
		exit;
	}

	private function render_tab_layer1(): void {
		// ── Layer 0 status panel (deployment + hold queue + score histogram) ──
		echo '<div class="sids-section" data-sids-layer0-status>';
		echo '<div class="sids-section-header">';
		echo '<h3>📡 ' . esc_html__( 'Layer 0 — Interceptor', 'smart-ids' ) . '</h3>';
		echo '<span class="sids-section-sub">' . esc_html__( 'Pre-WordPress request gatekeeper', 'smart-ids' ) . '</span>';
		echo '</div>';
		echo '<div class="sids-l0-grid">';

		echo '<div class="sids-l0-deployment">';
		echo '<h4>' . esc_html__( 'Deployment', 'smart-ids' ) . '</h4>';
		echo '<ul class="sids-l0-flags" data-sids-l0-deployment><li><em>' . esc_html__( 'Loading…', 'smart-ids' ) . '</em></li></ul>';
		echo '</div>';

		echo '<div class="sids-l0-histogram">';
		echo '<h4>' . esc_html__( 'Score distribution (24h)', 'smart-ids' ) . '</h4>';
		echo '<div data-sids-l0-histogram class="sids-histogram-bars"><em>' . esc_html__( 'Loading…', 'smart-ids' ) . '</em></div>';
		echo '</div>';

		echo '</div>'; // grid

		echo '<h4 style="margin-top:18px">' . esc_html__( 'Hold queue (latest 20)', 'smart-ids' ) . '</h4>';
		echo '<table class="wp-list-table widefat striped sids-table" data-sids-l0-queue>';
		echo '<thead><tr>'
			. '<th>' . esc_html__( 'Time', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'File', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'IP', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Score', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Route', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Status', 'smart-ids' ) . '</th>'
			. '<th data-sids-no-sort>' . esc_html__( 'Options', 'smart-ids' ) . '</th>'
			. '</tr></thead>';
		echo '<tbody><tr><td colspan="7"><em>' . esc_html__( 'Loading…', 'smart-ids' ) . '</em></td></tr></tbody>';
		echo '</table>';
		echo '</div>';

		// ── WAF Event Log (live via /activity-feed?category=waf) ──
		echo '<div class="sids-section">';
		echo '<h3>🔥 ' . esc_html__( 'WAF Event Log', 'smart-ids' ) . '</h3>';
		echo '<table class="wp-list-table widefat striped sids-table" data-sids-waf-log>';
		echo '<thead><tr>'
			. '<th>' . esc_html__( 'Time', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'IP', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Attack', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Payload', 'smart-ids' ) . '</th>'
			. '<th data-sids-no-sort>' . esc_html__( 'Options', 'smart-ids' ) . '</th>'
			. '</tr></thead>';
		echo '<tbody><tr><td colspan="5"><em>' . esc_html__( 'Loading…', 'smart-ids' ) . '</em></td></tr></tbody>';
		echo '</table>';
		echo '</div>';

		// ── FIM Baseline (live, paginated, searchable, scrollable) ──
		echo '<div class="sids-section" data-sids-fim>';
		echo '<div class="sids-section-header">';
		echo '<h3>🔍 ' . esc_html__( 'FIM Baseline', 'smart-ids' ) . '</h3>';
		echo '<span><input type="search" class="sids-filter-input" data-sids-fim-search placeholder="' . esc_attr__( 'Filter path…', 'smart-ids' ) . '" /> <span class="sids-filter-count" data-sids-fim-total></span></span>';
		echo '</div>';
		echo '<div class="sids-fim-scroll">';
		echo '<table class="wp-list-table widefat striped sids-table">';
		echo '<thead><tr>'
			. '<th>' . esc_html__( 'File', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Hash', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Last Checked', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Last Modified', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Status', 'smart-ids' ) . '</th>'
			. '<th data-sids-no-sort>' . esc_html__( 'Options', 'smart-ids' ) . '</th>'
			. '</tr></thead>';
		echo '<tbody data-sids-fim-body><tr><td colspan="6"><em>' . esc_html__( 'Loading…', 'smart-ids' ) . '</em></td></tr></tbody>';
		echo '</table>';
		echo '</div>';
		echo '</div>';

		// ── Brute Force Jail (live) ──
		echo '<div class="sids-section">';
		echo '<div class="sids-section-header">';
		echo '<h3>🔒 ' . esc_html__( 'Brute Force Jail', 'smart-ids' ) . '</h3>';
		// Compact summary of current settings + deep-link to tune them.
		if ( class_exists( 'Smart_IDS_Brute_Force' ) ) {
			$cfg = Smart_IDS_Brute_Force::get_settings();
			$settings_url = add_query_arg( array( 'page' => self::MENU_SLUG, 'tab' => 'settings' ), admin_url( 'admin.php' ) ) . '#smart_ids_bf_section';
			printf(
				'<span class="sids-section-sub">%s · <a href="%s">%s</a></span>',
				esc_html( sprintf(
					/* translators: 1: lockout threshold, 2: lockout duration in minutes, 3: admin multiplier */
					__( 'Threshold: %1$d fails · Lockout: %2$d min · Admin penalty: ×%3$d', 'smart-ids' ),
					(int) $cfg['threshold'], (int) $cfg['lockout_min'], (int) $cfg['admin_penalty']
				) ),
				esc_url( $settings_url ),
				esc_html__( 'Tune', 'smart-ids' )
			);
		}
		echo '</div>';
		echo '<table class="wp-list-table widefat striped sids-table" data-sids-bf-jail>';
		echo '<thead><tr>'
			. '<th>' . esc_html__( 'IP', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Attempts', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Locked until', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'TTL', 'smart-ids' ) . '</th>'
			. '<th data-sids-no-sort>' . esc_html__( 'Options', 'smart-ids' ) . '</th>'
			. '</tr></thead>';
		echo '<tbody><tr><td colspan="5"><em>' . esc_html__( 'Loading…', 'smart-ids' ) . '</em></td></tr></tbody>';
		echo '</table>';
		echo '</div>';

		$this->render_drawer_shell();
	}

	private function render_tab_layer2(): void {
		// ── Proactive Traps (Honey Token + Decoy Credentials) ──
		echo '<div class="sids-section" data-sids-traps>';
		echo '<div class="sids-section-header">';
		echo '<h3>🪤 ' . esc_html__( 'Proactive Traps', 'smart-ids' ) . ' <span class="sids-section-sub">' . esc_html__( "Fake files no real user knows about. Anyone who finds them is, by definition, an attacker scanning your site.", 'smart-ids' ) . '</span></h3>';
		echo '</div>';

		echo '<div class="sids-traps-grid">';

		// ── Honey Token card ──
		echo '<div class="sids-trap-card" data-sids-honey-card>';
		echo '<div class="sids-trap-card-header">';
		echo '<div>';
		echo '<span class="sids-trap-card-title">🍯 ' . esc_html__( 'Honey Token', 'smart-ids' ) . '</span>';
		echo '<p class="sids-trap-card-tagline">' . esc_html__( 'A fake "database backup" PHP file. Whoever opens it gets a permanent ban.', 'smart-ids' ) . '</p>';
		echo '</div>';
		echo '<span class="sids-pill sids-pill-gray" data-sids-honey-pill title="' . esc_attr__( 'Armed = the decoy file exists on disk and will trip on access. Disarmed = the file was removed and the trap is inactive.', 'smart-ids' ) . '">—</span>';
		echo '</div>';

		// Hero trip counter — big number for instant scan.
		echo '<div class="sids-trap-hero">';
		echo '<div class="sids-trap-hero-num" data-sids-honey-count>—</div>';
		echo '<div class="sids-trap-hero-label">' . esc_html__( 'attackers caught', 'smart-ids' ) . '</div>';
		echo '</div>';

		echo '<dl class="sids-trap-card-body">';
		echo '<dt>' . esc_html__( 'Decoy file', 'smart-ids' ) . '</dt>';
		echo '<dd><code class="sids-code sids-trap-filename" data-sids-honey-filename>—</code> '
			. '<button class="sids-icon-btn" title="' . esc_attr__( 'Copy filename', 'smart-ids' ) . '" data-sids-honey-copy>📋</button></dd>';
		echo '<dt>' . esc_html__( 'Last caught', 'smart-ids' ) . '</dt><dd data-sids-honey-last>—</dd>';
		echo '</dl>';

		echo '<div class="sids-trap-actions">';
		echo '<a class="button" href="' . esc_url( add_query_arg( array( 'page' => self::MENU_SLUG, 'tab' => 'threats', 'cat' => 'honeytoken' ), admin_url( 'admin.php' ) ) ) . '">' . esc_html__( 'View attack history', 'smart-ids' ) . ' →</a>';
		echo '</div>';
		echo '</div>';

		// ── Decoy Credentials card ──
		echo '<div class="sids-trap-card" data-sids-canary-card>';
		echo '<div class="sids-trap-card-header">';
		echo '<div>';
		echo '<span class="sids-trap-card-title">🪙 ' . esc_html__( 'Decoy Credentials', 'smart-ids' ) . '</span>';
		echo '<p class="sids-trap-card-tagline">' . esc_html__( 'Fake config / .env files with credentials that work nowhere. If they ever appear in stolen data, you know you were breached.', 'smart-ids' ) . '</p>';
		echo '</div>';
		echo '<span class="sids-pill sids-pill-gray" data-sids-canary-pill title="' . esc_attr__( 'Deployed = both decoys are on disk. Partial = one is missing. None = the trap is inactive.', 'smart-ids' ) . '">—</span>';
		echo '</div>';
		echo '<ul class="sids-canary-list" data-sids-canary-list><li><em>' . esc_html__( 'Loading…', 'smart-ids' ) . '</em></li></ul>';
		echo '<p class="sids-trap-note">' . esc_html__( 'These files are passive bait — the plugin can\'t see them get read. Their value is post-incident: if an attacker exfiltrates these credentials and someone tries to use them, you know exactly what was stolen.', 'smart-ids' ) . '</p>';
		echo '</div>';

		echo '</div>'; // grid
		echo '</div>';

		// ── C2 Surveillance — every host this WP has talked to (or had a held
		// webshell try to talk to), grouped by host. Spec: the system OBSERVES;
		// the admin decides which hosts to enforce against via iptables.
		// "Surveillance" is accurate — it's monitoring, not deception. Real
		// deception primitives live in Layer 2 (HoneyToken / Canary) and write
		// to sids_logs + sids_attack_log under their own event types.
		echo '<div class="sids-section">';
		echo '<h3>🌐 ' . esc_html__( 'C2 Surveillance', 'smart-ids' ) . ' <span class="sids-section-sub">' . esc_html__( 'Every external host this site has connected to (or that an attacker tried to reach), grouped by host. You decide which ones to block.', 'smart-ids' ) . '</span></h3>';
		echo '<table class="wp-list-table widefat striped sids-table" data-sids-c2-surveillance>';
		echo '<thead><tr>'
			. '<th>' . esc_html__( 'Host', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Direction', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Resolved IP', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Hits', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Files', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Last seen', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Status', 'smart-ids' ) . '</th>'
			. '<th data-sids-no-sort>' . esc_html__( 'Actions', 'smart-ids' ) . '</th>'
			. '</tr></thead>';
		echo '<tbody><tr><td colspan="8"><em>' . esc_html__( 'Loading…', 'smart-ids' ) . '</em></td></tr></tbody>';
		echo '</table>';
		echo '</div>';

		// ── C2 Connections Log retired (v1.1.39) ──
		// The flat chronological stream of sids_deception_log rows was removed:
		// its outbound half is now in "Live PHP Traffic" below, and its inbound
		// "extracted C2 host + block" function is better served by the
		// host-grouped "C2 Surveillance" panel above. The /c2-events endpoint
		// and refreshDeceptionLog() JS remain available but dormant.

		// ── Live PHP Traffic — full request ledger, both directions ──
		// inbound  = EVERY PHP request the Layer 0 prepend saw (incl. direct
		//            webshell hits where WordPress never boots), with the URL,
		//            target file and heuristic score, read from the flat
		//            traffic.log the prepend appends to.
		// outbound = the site's own egress (from the C2 table).
		echo '<div class="sids-section" data-sids-traffic-section>';
		echo '<div class="sids-section-header">';
		echo '<h3>📡 ' . esc_html__( 'Live PHP Traffic', 'smart-ids' ) . ' <span class="sids-section-sub" data-sids-traffic-count></span></h3>';
		echo '<span class="sids-section-sub">' . esc_html__( 'Every PHP request in and out, with its URL · inbound = a request that ran a PHP file · outbound = this site calling an external service. Static files (images/CSS/JS) never run PHP, so they are not listed.', 'smart-ids' ) . '</span>';
		echo '</div>';
		echo '<div class="sids-feed-chipbar" data-sids-traffic-chipbar>';
		echo '<a href="#" class="sids-chip sids-chip-active" data-sids-traffic-dir="">' . esc_html__( 'All', 'smart-ids' ) . '</a>';
		echo '<a href="#" class="sids-chip" data-sids-traffic-dir="inbound">' . esc_html__( 'Inbound', 'smart-ids' ) . '</a>';
		echo '<a href="#" class="sids-chip" data-sids-traffic-dir="outbound">' . esc_html__( 'Outbound', 'smart-ids' ) . '</a>';
		echo '<button type="button" class="sids-icon-btn" data-sids-traffic-pause title="' . esc_attr__( 'Pause auto-refresh', 'smart-ids' ) . '">⏸</button>';
		echo '<button type="button" class="sids-icon-btn" data-sids-traffic-refresh title="' . esc_attr__( 'Refresh now', 'smart-ids' ) . '">⟳</button>';
		echo '</div>';
		echo '<table class="wp-list-table widefat striped sids-table" data-sids-traffic-log>';
		echo '<thead><tr>'
			. '<th>' . esc_html__( 'Time', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Direction', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'IP', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Method', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'URL', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'PHP File', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Verdict', 'smart-ids' ) . '</th>'
			. '<th data-sids-no-sort>' . esc_html__( 'Options', 'smart-ids' ) . '</th>'
			. '</tr></thead>';
		echo '<tbody><tr><td colspan="8"><em>' . esc_html__( 'Loading…', 'smart-ids' ) . '</em></td></tr></tbody>';
		echo '</table>';
		echo '</div>';

		// ── Immutability Monitor (live) ──
		echo '<div class="sids-section">';
		echo '<h3>🛡️ ' . esc_html__( 'Immutability Monitor', 'smart-ids' ) . '</h3>';
		echo '<table class="wp-list-table widefat striped sids-table" data-sids-immutability-log>';
		echo '<thead><tr>'
			. '<th>' . esc_html__( 'Time', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Event', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Status', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Summary', 'smart-ids' ) . '</th>'
			. '<th data-sids-no-sort>' . esc_html__( 'Options', 'smart-ids' ) . '</th>'
			. '</tr></thead>';
		echo '<tbody><tr><td colspan="5"><em>' . esc_html__( 'Loading…', 'smart-ids' ) . '</em></td></tr></tbody>';
		echo '</table>';
		echo '</div>';

		// ── Uploads (Magika + magic-byte blocks) ──
		echo '<div class="sids-section">';
		echo '<h3>📤 ' . esc_html__( 'Upload Guard', 'smart-ids' ) . '</h3>';
		echo '<table class="wp-list-table widefat striped sids-table" data-sids-upload-log>';
		echo '<thead><tr>'
			. '<th>' . esc_html__( 'Time', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Attacker IP', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Block Reason', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Filename', 'smart-ids' ) . '</th>'
			. '<th data-sids-no-sort>' . esc_html__( 'Options', 'smart-ids' ) . '</th>'
			. '</tr></thead>';
		echo '<tbody><tr><td colspan="5"><em>' . esc_html__( 'Loading…', 'smart-ids' ) . '</em></td></tr></tbody>';
		echo '</table>';
		echo '</div>';

		$this->render_drawer_shell();
	}

	private function render_tab_layer3(): void {
		// ── ML Telemetry (live via /health-strip) ──
		echo '<div class="sids-section">';
		echo '<h3>🧠 ' . esc_html__( 'ML Engine Telemetry', 'smart-ids' ) . '</h3>';
		echo '<div class="sids-l3-telemetry" data-sids-ml-telemetry>';
		echo '<div class="sids-l3-cell"><div class="sids-l3-key">' . esc_html__( 'Status', 'smart-ids' ) . '</div><div class="sids-l3-val" data-key="status">…</div></div>';
		echo '<div class="sids-l3-cell"><div class="sids-l3-key">' . esc_html__( 'Whitelist', 'smart-ids' ) . '</div><div class="sids-l3-val" data-key="whitelist">…</div></div>';
		echo '<div class="sids-l3-cell"><div class="sids-l3-key">' . esc_html__( 'Last latency', 'smart-ids' ) . '</div><div class="sids-l3-val" data-key="latency">…</div></div>';
		echo '<div class="sids-l3-cell"><div class="sids-l3-key">' . esc_html__( 'LLM Provider', 'smart-ids' ) . '</div><div class="sids-l3-val" data-key="llm_provider">…</div></div>';
		echo '<button type="button" class="button" data-sids-test="ml">' . esc_html__( 'Run /health probe', 'smart-ids' ) . '</button>';
		echo '<span class="sids-test-result" data-sids-test-result></span>';
		echo '</div>';
		echo '</div>';

		// ── XAI Forensics Lab (live, all decisions) ──
		echo '<div class="sids-section">';
		echo '<h3>🔬 ' . esc_html__( 'XAI Forensics Lab', 'smart-ids' ) . '</h3>';
		echo '<p class="description">' . esc_html__( 'Every decision the hybrid engine has rendered. Click 🔬 to open the full XAI report for a row.', 'smart-ids' ) . '</p>';
		echo '<table class="wp-list-table widefat striped sids-table" data-sids-xai-lab>';
		echo '<thead><tr>'
			. '<th>' . esc_html__( 'Created', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'File', 'smart-ids' ) . '</th>'
			. '<th>' . esc_html__( 'Status', 'smart-ids' ) . '</th>'
			. '<th>RF</th>'
			. '<th>NG</th>'
			. '<th>mean</th>'
			. '<th>' . esc_html__( 'Route', 'smart-ids' ) . '</th>'
			. '<th data-sids-no-sort>' . esc_html__( 'Options', 'smart-ids' ) . '</th>'
			. '</tr></thead>';
		echo '<tbody><tr><td colspan="8"><em>' . esc_html__( 'Loading…', 'smart-ids' ) . '</em></td></tr></tbody>';
		echo '</table>';
		echo '</div>';

		$this->render_drawer_shell();
	}

	private function render_tab_settings(): void {
		// Surface admin notices from sanitize callbacks or maintenance actions.
		settings_errors( 'smart_ids_admin' );
		settings_errors( 'smart_ids_llm_api_key_input' );

		// ── Main settings form, fields registered by Smart_IDS_Settings ──
		echo '<form method="post" action="options.php" class="sids-settings-form">';
		settings_fields( 'smart_ids_settings_group' );
		// do_settings_sections renders every section + field registered in class-smart-ids-settings.php
		do_settings_sections( 'smart-ids-settings' );

		// Inline Test-Connection buttons, fired by JS.
		echo '<div class="sids-test-row">';
		echo '<button type="button" class="button" data-sids-test="ml">' . esc_html__( 'Test ML Connection', 'smart-ids' ) . '</button>';
		echo '<button type="button" class="button" data-sids-test="llm">' . esc_html__( 'Test LLM Connection', 'smart-ids' ) . '</button>';
		echo '<span class="sids-test-result" data-sids-test-result></span>';
		echo '</div>';

		submit_button( __( 'Save Configuration', 'smart-ids' ), 'primary sids-btn-primary' );
		echo '</form>';

		// ── Decision-rule diagram (read-only, replaces the V3 threshold slider) ──
		echo '<div class="sids-section">';
		echo '<h3>' . esc_html__( 'Locked decision rule', 'smart-ids' ) . '</h3>';
		echo '<p class="description">' . esc_html__( 'These thresholds are part of the spec and calibrated against the model\'s test data. They are not user-configurable. Per-file overrides are available from the forensics view.', 'smart-ids' ) . '</p>';
		echo '<table class="sids-rule-table">';
		echo '<tr><th>chain detector match</th>                          <td class="sids-rule-block">→ BLOCK</td></tr>';
		echo '<tr><th>RF ≥ 0.85 AND NG ≥ 0.85</th>                       <td class="sids-rule-block">→ BLOCK</td></tr>';
		echo '<tr><th>mean(RF, NG) ≥ 0.85 AND |RF − NG| ≤ 0.10</th>      <td class="sids-rule-block">→ BLOCK</td></tr>';
		echo '<tr><th>mean(RF, NG) ≥ 0.60 (else)</th>                    <td class="sids-rule-quar">→ QUARANTINE + LLM</td></tr>';
		echo '<tr><th>mean(RF, NG) &lt; 0.60</th>                        <td class="sids-rule-pass">→ PASS + cache</td></tr>';
		echo '</table>';
		echo '</div>';

		// ── Infrastructure checklist (read-only probe sweep, JS-populated) ──
		echo '<div class="sids-section" data-sids-infrastructure>';
		echo '<div class="sids-section-header">';
		echo '<h3>' . esc_html__( 'Infrastructure checklist', 'smart-ids' ) . '</h3>';
		echo '<button type="button" class="button" data-sids-infrastructure-refresh>' . esc_html__( 'Refresh', 'smart-ids' ) . '</button>';
		echo '</div>';
		echo '<p class="description">' . esc_html__( 'Live probes of the host environment. Click a red row to copy its fix command.', 'smart-ids' ) . '</p>';
		echo '<table class="sids-infra-table">';
		echo '<thead><tr><th>' . esc_html__( 'Check', 'smart-ids' ) . '</th><th>' . esc_html__( 'Status', 'smart-ids' ) . '</th><th>' . esc_html__( 'Fix (if not green)', 'smart-ids' ) . '</th></tr></thead>';
		echo '<tbody data-sids-infrastructure-body><tr><td colspan="3"><em>' . esc_html__( 'Loading probes…', 'smart-ids' ) . '</em></td></tr></tbody>';
		echo '</table>';
		echo '</div>';
	}

	private function render_tab_admin(): void {
		// ── PFE Defense Report (Phase 7) ──
		echo '<div class="sids-section sids-report-launcher">';
		echo '<h3>📄 ' . esc_html__( 'PFE Defense Report', 'smart-ids' ) . '</h3>';
		echo '<p class="description">' . esc_html__( 'Generate a printable report summarizing attacks blocked, detection breakdown by layer, LLM verdict distribution, top attacker IPs, and model metrics. Opens in a new tab; use your browser\'s Print → Save as PDF.', 'smart-ids' ) . '</p>';
		echo '<form method="get" target="_blank" action="' . esc_url( admin_url( 'admin.php' ) ) . '">';
		echo '<input type="hidden" name="page" value="' . esc_attr( self::REPORT_SLUG ) . '" />';
		echo '<label>' . esc_html__( 'Window:', 'smart-ids' ) . ' ';
		echo '<select name="days">';
		foreach ( array( 7 => '7 days', 14 => '14 days', 30 => '30 days', 90 => '90 days', 365 => '365 days' ) as $val => $label ) {
			$sel = ( 30 === $val ) ? ' selected' : '';
			printf( '<option value="%d"%s>%s</option>', (int) $val, esc_attr( $sel ), esc_html( $label ) );
		}
		echo '</select></label> ';
		echo '<button type="submit" class="button sids-btn-primary">📄 ' . esc_html__( 'Generate PFE Report', 'smart-ids' ) . '</button>';
		echo '</form>';
		echo '</div>';

		echo '<div class="sids-section">';
		echo '<h3>' . esc_html__( 'Audit Log', 'smart-ids' ) . '</h3>';
		$this->render_audit_log_table();
		echo '</div>';
		echo '<div class="sids-grid">';
		echo '<div class="sids-section">';
		echo '<h3>' . esc_html__( 'Maintenance', 'smart-ids' ) . '</h3>';
		$this->render_danger_zone();
		echo '</div>';
		echo '<div class="sids-section">';
		echo '<h3>' . esc_html__( 'Export Data', 'smart-ids' ) . '</h3>';
		$this->render_export_form();
		echo '</div>';
		echo '</div>';
	}

	private function render_waf_log_table(): void {
		global $wpdb;
		$table = $wpdb->prefix . 'sids_logs';
		$rows  = $wpdb->get_results( "SELECT time, event_type, ip_address, details FROM {$table} WHERE event_type = 'FIREWALL_BLOCK' ORDER BY time DESC LIMIT 50" ); // phpcs:ignore
		if ( ! $rows ) { echo '<p><em>' . esc_html__( 'No WAF blocks recorded.', 'smart-ids' ) . '</em></p>'; return; }
		echo '<table class="wp-list-table widefat striped sids-table">';
		echo '<thead><tr><th>' . esc_html__( 'Time', 'smart-ids' ) . '</th><th>' . esc_html__( 'IP', 'smart-ids' ) . '</th><th>' . esc_html__( 'Attack', 'smart-ids' ) . '</th><th>' . esc_html__( 'Payload', 'smart-ids' ) . '</th></tr></thead><tbody>';
		foreach ( $rows as $r ) {
			$d = json_decode( $r->details, true );
			$type = $d['attack_type'] ?? 'Unknown';
			$payload = isset( $d['payload'] ) ? substr( (string) $d['payload'], 0, 100 ) : '—';
			echo '<tr><td>' . esc_html( $r->time ) . '</td><td><code class="sids-code">' . esc_html( $r->ip_address ) . '</code></td><td>' . esc_html( $type ) . '</td><td><code class="sids-code">' . esc_html( $payload ) . '</code></td></tr>';
		}
		echo '</tbody></table>';
	}

	private function render_fim_baseline_table(): void {
		global $wpdb;
		$table = $wpdb->prefix . 'sids_fim_hashes';
		$rows  = $wpdb->get_results( "SELECT file_path, expected_hash, last_checked FROM {$table} ORDER BY last_checked DESC LIMIT 100" ); // phpcs:ignore
		if ( ! $rows ) { echo '<p><em>' . esc_html__( 'Baseline not generated yet.', 'smart-ids' ) . '</em></p>'; return; }
		echo '<p>' . esc_html__( 'Showing latest 100 monitored files.', 'smart-ids' ) . '</p>';
		echo '<table class="wp-list-table widefat striped sids-table">';
		echo '<thead><tr><th>' . esc_html__( 'File', 'smart-ids' ) . '</th><th>' . esc_html__( 'Hash', 'smart-ids' ) . '</th><th>' . esc_html__( 'Checked', 'smart-ids' ) . '</th></tr></thead><tbody>';
		foreach ( $rows as $r ) {
			echo '<tr><td><code class="sids-code">' . esc_html( basename( $r->file_path ) ) . '</code></td><td><code class="sids-code">' . esc_html( substr( $r->expected_hash, 0, 16 ) ) . '…</code></td><td>' . esc_html( $r->last_checked ) . '</td></tr>';
		}
		echo '</tbody></table>';
	}

	private function render_bruteforce_table(): void {
		global $wpdb;
		$table = $wpdb->prefix . 'sids_ip_blocks';
		$rows  = $wpdb->get_results( "SELECT ip_address, failed_attempts, lockout_time FROM {$table} ORDER BY lockout_time DESC LIMIT 100" ); // phpcs:ignore
		if ( ! $rows ) { echo '<p><em>' . esc_html__( 'No IPs currently locked out.', 'smart-ids' ) . '</em></p>'; return; }
		echo '<table class="wp-list-table widefat striped sids-table">';
		echo '<thead><tr><th>' . esc_html__( 'IP Address', 'smart-ids' ) . '</th><th>' . esc_html__( 'Attempts', 'smart-ids' ) . '</th><th>' . esc_html__( 'Until', 'smart-ids' ) . '</th></tr></thead><tbody>';
		foreach ( $rows as $r ) {
			echo '<tr><td><code class="sids-code">' . esc_html( $r->ip_address ) . '</code></td><td>' . esc_html( $r->failed_attempts ) . '</td><td>' . esc_html( $r->lockout_time ) . '</td></tr>';
		}
		echo '</tbody></table>';
	}

	private function render_deception_log_table(): void {
		global $wpdb;
		$table = $wpdb->prefix . 'sids_deception_log';
		$rows  = $wpdb->get_results( "SELECT ts, attacker_ip, c2_url, method FROM {$table} ORDER BY ts DESC LIMIT 50" ); // phpcs:ignore
		if ( ! $rows ) { echo '<p><em>' . esc_html__( 'No deception events triggered.', 'smart-ids' ) . '</em></p>'; return; }
		echo '<table class="wp-list-table widefat striped sids-table">';
		echo '<thead><tr><th>' . esc_html__( 'Time', 'smart-ids' ) . '</th><th>' . esc_html__( 'Attacker', 'smart-ids' ) . '</th><th>' . esc_html__( 'C2 URL', 'smart-ids' ) . '</th><th>' . esc_html__( 'Action', 'smart-ids' ) . '</th></tr></thead><tbody>';
		foreach ( $rows as $r ) {
			echo '<tr><td>' . esc_html( $r->ts ) . '</td><td><code class="sids-code">' . esc_html( $r->attacker_ip ) . '</code></td><td><code class="sids-code">' . esc_html( $r->c2_url ) . '</code></td><td>' . esc_html( $r->method ) . '</td></tr>';
		}
		echo '</tbody></table>';
	}

	private function render_upload_guard_table(): void {
		global $wpdb;
		$table = $wpdb->prefix . 'sids_logs';
		$rows  = $wpdb->get_results( "SELECT time, event_type, ip_address, details FROM {$table} WHERE event_type IN ('MAGIC_BYTE_SPOOFING','MAGIKA_FAILSAFE_REJECT','ML_UPLOAD_REJECT','C2_UPLOAD_BLOCK') ORDER BY time DESC LIMIT 50" ); // phpcs:ignore
		if ( ! $rows ) { echo '<p><em>' . esc_html__( 'No malicious uploads blocked.', 'smart-ids' ) . '</em></p>'; return; }
		echo '<table class="wp-list-table widefat striped sids-table">';
		echo '<thead><tr><th>' . esc_html__( 'Time', 'smart-ids' ) . '</th><th>' . esc_html__( 'Type', 'smart-ids' ) . '</th><th>' . esc_html__( 'IP', 'smart-ids' ) . '</th><th>' . esc_html__( 'Detail', 'smart-ids' ) . '</th></tr></thead><tbody>';
		foreach ( $rows as $r ) {
			echo '<tr><td>' . esc_html( $r->time ) . '</td><td>' . esc_html( $r->event_type ) . '</td><td><code class="sids-code">' . esc_html( $r->ip_address ) . '</code></td><td><code class="sids-code">' . esc_html( substr( $r->details, 0, 80 ) ) . '</code></td></tr>';
		}
		echo '</tbody></table>';
	}

	private function render_pending_review_table(): void {
		global $wpdb;
		$table = $wpdb->prefix . 'sids_blocklist';
		$rows  = $wpdb->get_results( "SELECT id, file_path, status, rf_score, ng_score, created_at FROM {$table} WHERE status IN ('quarantined','pending_block','pending_quarantine','llm_confirmed_malicious') ORDER BY created_at DESC LIMIT 50" ); // phpcs:ignore
		if ( ! $rows ) { echo '<p><em>' . esc_html__( 'No pending items.', 'smart-ids' ) . '</em></p>'; return; }
		$rest_url = rest_url( 'smart-ids/v1/quarantine' );
		$nonce    = wp_create_nonce( 'wp_rest' );
		echo '<table class="wp-list-table widefat striped sids-table">';
		echo '<thead><tr><th>' . esc_html__( 'File', 'smart-ids' ) . '</th><th>' . esc_html__( 'Status', 'smart-ids' ) . '</th><th>RF</th><th>NG</th><th>' . esc_html__( 'Action', 'smart-ids' ) . '</th></tr></thead><tbody>';
		foreach ( $rows as $r ) {
			$forensics_url = add_query_arg( array( 'page' => self::FORENSICS_SLUG, 'id' => $r->id ), admin_url( 'admin.php' ) );
			echo '<tr>';
			echo '<td><a href="' . esc_url( $forensics_url ) . '">' . esc_html( basename( $r->file_path ) ) . '</a></td>';
			echo '<td>' . esc_html( $r->status ) . '</td>';
			echo '<td>' . esc_html( $r->rf_score ) . '</td>';
			echo '<td>' . esc_html( $r->ng_score ) . '</td>';
			echo '<td>';
			echo '<a class="button" href="' . esc_url( $forensics_url ) . '">' . esc_html__( 'Forensics', 'smart-ids' ) . '</a> ';
			echo '<button class="button sids-action-release" data-url="' . esc_url( $rest_url . '/' . $r->id . '/release' ) . '" data-nonce="' . esc_attr( $nonce ) . '">' . esc_html__( 'Release', 'smart-ids' ) . '</button> ';
			echo '<button class="button sids-action-purge" data-url="' . esc_url( $rest_url . '/' . $r->id . '/purge' ) . '" data-nonce="' . esc_attr( $nonce ) . '">' . esc_html__( 'Purge', 'smart-ids' ) . '</button>';
			echo '</td></tr>';
		}
		echo '</tbody></table>';
	}

	private function render_audit_log_table(): void {
		global $wpdb;
		$table = $wpdb->prefix . 'sids_logs';
		$rows  = $wpdb->get_results( "SELECT time, event_type, ip_address, details FROM {$table} WHERE event_type = 'ADMIN_VERDICT' ORDER BY time DESC LIMIT 50" ); // phpcs:ignore
		if ( ! $rows ) { echo '<p><em>' . esc_html__( 'No admin actions logged.', 'smart-ids' ) . '</em></p>'; return; }
		echo '<table class="wp-list-table widefat striped sids-table sids-table-datatable">';
		echo '<thead><tr><th>' . esc_html__( 'Time', 'smart-ids' ) . '</th><th>' . esc_html__( 'IP', 'smart-ids' ) . '</th><th>' . esc_html__( 'Action', 'smart-ids' ) . '</th><th>' . esc_html__( 'Detail', 'smart-ids' ) . '</th></tr></thead><tbody>';
		foreach ( $rows as $r ) {
			$d = json_decode( $r->details, true );
			$action = $d['action'] ?? '—';
			$detail = $d['file'] ?? wp_json_encode( $d );
			if ( strlen( $detail ) > 80 ) {
				$detail = substr( $detail, 0, 80 ) . '…';
			}
			echo '<tr><td>' . esc_html( $r->time ) . '</td><td><code class="sids-code">' . esc_html( $r->ip_address ) . '</code></td><td>' . esc_html( $action ) . '</td><td><code class="sids-code">' . esc_html( $detail ) . '</code></td></tr>';
		}
		echo '</tbody></table>';
	}

	private function render_export_form(): void {
		echo '<p>' . esc_html__( 'Download security data for offline analysis.', 'smart-ids' ) . '</p>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		wp_nonce_field( 'smart_ids_export_csv', 'sids_export_nonce' );
		echo '<input type="hidden" name="action" value="smart_ids_export_csv"/>';
		echo '<p><button type="submit" class="button">' . esc_html__( 'Export Blocklist CSV', 'smart-ids' ) . '</button></p>';
		echo '</form>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		wp_nonce_field( 'smart_ids_export_json', 'sids_export_nonce_json' );
		echo '<p><label>' . esc_html__( 'Table:', 'smart-ids' ) . ' <select name="sids_table">';
		foreach ( array( 'sids_logs', 'sids_blocklist', 'sids_ip_blocks', 'sids_deception_log', 'sids_notifications' ) as $tbl ) {
			echo '<option value="' . esc_attr( $tbl ) . '">' . esc_html( $tbl ) . '</option>';
		}
		echo '</select></label> <label>' . esc_html__( 'Rows:', 'smart-ids' ) . ' <input type="number" name="sids_limit" value="1000" min="1" max="10000" style="width:80px"/></label></p>';
		echo '<input type="hidden" name="action" value="smart_ids_export_json"/>';
		echo '<p><button type="submit" class="button">' . esc_html__( 'Export JSON', 'smart-ids' ) . '</button></p>';
		echo '</form>';
	}

	private function render_danger_zone(): void {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="sids-maintenance-form" data-confirm="' . esc_attr__( 'Re-deploy the Layer 0 interceptor?', 'smart-ids' ) . '">';
		wp_nonce_field( 'smart_ids_maintenance', 'sids_maintenance_nonce' );
		echo '<input type="hidden" name="action" value="smart_ids_maintenance"/><input type="hidden" name="sids_task" value="redeploy_interceptor"/>';
		echo '<p><button type="submit" class="button">' . esc_html__( 'Re-deploy Layer 0 Interceptor', 'smart-ids' ) . '</button></p>';
		echo '</form>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="sids-maintenance-form" data-confirm="' . esc_attr__( 'Clear the ML verdict cache?', 'smart-ids' ) . '">';
		wp_nonce_field( 'smart_ids_maintenance', 'sids_maintenance_nonce' );
		echo '<input type="hidden" name="action" value="smart_ids_maintenance"/><input type="hidden" name="sids_task" value="clear_cache"/>';
		echo '<p><button type="submit" class="button">' . esc_html__( 'Clear Verdict Cache', 'smart-ids' ) . '</button></p>';
		echo '</form>';
		// SAFE: restore-everything flush. Brings quarantined files back to their
		// original paths, clears verdict cache, releases all blocks, truncates IP
		// jail. Does NOT delete anything from disk.
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="sids-maintenance-form" data-confirm="' . esc_attr__( 'Restore all quarantined files, clear caches, and release all IP blocks?', 'smart-ids' ) . '">';
		wp_nonce_field( 'smart_ids_maintenance', 'sids_maintenance_nonce' );
		echo '<input type="hidden" name="action" value="smart_ids_maintenance"/><input type="hidden" name="sids_task" value="flush_all"/>';
		echo '<p><button type="submit" class="button">' . esc_html__( '↩ Reset State (restore quarantine + clear caches + release blocks)', 'smart-ids' ) . '</button>';
		echo ' <span style="color:var(--sids-text);font-size:11px">' . esc_html__( 'Safe — restores files, does not delete anything.', 'smart-ids' ) . '</span></p>';
		echo '</form>';

		// DESTRUCTIVE: permanently delete every .smartids-quarantine shadow file.
		// Originals were already moved by the quarantine step, so this loses the
		// only remaining copy of those files. Use only when you've confirmed
		// they're real malware.
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="sids-maintenance-form" data-confirm="' . esc_attr__( 'PERMANENTLY delete every quarantined file. There is no undo. Continue?', 'smart-ids' ) . '">';
		wp_nonce_field( 'smart_ids_maintenance', 'sids_maintenance_nonce' );
		echo '<input type="hidden" name="action" value="smart_ids_maintenance"/><input type="hidden" name="sids_task" value="purge_quarantine"/>';
		echo '<p><button type="submit" class="button sids-btn-danger">' . esc_html__( '⚠ Permanently Delete Quarantined Files', 'smart-ids' ) . '</button>';
		echo ' <span style="color:var(--sids-red);font-size:11px">' . esc_html__( 'No undo. Quarantined file contents lost forever.', 'smart-ids' ) . '</span></p>';
		echo '</form>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="sids-maintenance-form" data-confirm="' . esc_attr__( 'Delete ALL tables and config? This is PERMANENT.', 'smart-ids' ) . '">';
		wp_nonce_field( 'smart_ids_maintenance', 'sids_maintenance_nonce' );
		echo '<input type="hidden" name="action" value="smart_ids_maintenance"/><input type="hidden" name="sids_task" value="uninstall"/>';
		echo '<p><button type="submit" class="button sids-btn-danger">' . esc_html__( 'Uninstall Smart-IDS', 'smart-ids' ) . '</button></p>';
		echo '</form>';
	}

	private function render_recent_events_table( int $limit ): void {
		global $wpdb;
		$table = $wpdb->prefix . 'sids_logs';
		$rows  = $wpdb->get_results( "SELECT time, event_type, severity, ip_address, details FROM {$table} ORDER BY time DESC LIMIT {$limit}" ); // phpcs:ignore
		if ( ! $rows ) { echo '<p><em>' . esc_html__( 'No events yet.', 'smart-ids' ) . '</em></p>'; return; }
		echo '<table class="wp-list-table widefat striped sids-table">';
		echo '<thead><tr><th>' . esc_html__( 'Time', 'smart-ids' ) . '</th><th>' . esc_html__( 'Severity', 'smart-ids' ) . '</th><th>' . esc_html__( 'Type', 'smart-ids' ) . '</th><th>' . esc_html__( 'IP', 'smart-ids' ) . '</th><th>' . esc_html__( 'Detail', 'smart-ids' ) . '</th></tr></thead><tbody>';
		foreach ( $rows as $r ) {
			$details = json_decode( $r->details, true );
			$short   = is_array( $details ) ? wp_json_encode( $details ) : (string) $r->details;
			if ( strlen( $short ) > 120 ) { $short = substr( $short, 0, 120 ) . '…'; }
			echo '<tr><td>' . esc_html( $r->time ) . '</td><td>' . $this->severity_badge( (int) $r->severity ) . '</td><td>' . esc_html( $r->event_type ) . '</td><td><code class="sids-code">' . esc_html( $r->ip_address ) . '</code></td><td><code class="sids-code">' . esc_html( $short ) . '</code></td></tr>';
		}
		echo '</tbody></table>';
	}

	private function severity_badge( int $severity ): string {
		if ( $severity >= 8 ) { return '<span class="sids-badge critical">Critical</span>'; }
		if ( $severity >= 4 ) { return '<span class="sids-badge warn">Warn</span>'; }
		return '<span class="sids-badge info">Info</span>';
	}

	private function stat_card( string $label, $value, string $theme ): void {
		echo '<div class="sids-card ' . esc_attr( $theme ) . '">';
		echo '<div class="sids-card-value">' . esc_html( $value ) . '</div>';
		echo '<div class="sids-card-label">' . esc_html( $label ) . '</div>';
		echo '</div>';
	}

	private function get_overview_counts(): array {
		global $wpdb;
		$blocklist = $wpdb->prefix . 'sids_blocklist';
		$logs      = $wpdb->prefix . 'sids_logs';
		$ip_blocks = $wpdb->prefix . 'sids_ip_blocks';
		$since     = gmdate( 'Y-m-d H:i:s', strtotime( '-24 hours' ) );
		$q24h      = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$blocklist} WHERE status IN ('quarantined','pending_quarantine','llm_confirmed_malicious') AND created_at >= %s", $since ) );
		$l24h      = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$logs} WHERE event_type = 'LAYER0_HOLD' AND time >= %s", $since ) );
		$w24h      = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$logs} WHERE event_type = 'FIREWALL_BLOCK' AND time >= %s", $since ) );
		$ip_locked = (int) $wpdb->get_var( "SELECT COUNT(DISTINCT ip_address) FROM {$ip_blocks} WHERE lockout_time > NOW()" ); // phpcs:ignore
		$ml        = Smart_IDS::instance()->get_ml_client();
		$llm       = Smart_IDS::instance()->get_llm_client();
		return array( 'quarantined_24h' => $q24h, 'layer0_holds_24h' => $l24h, 'waf_blocks_24h' => $w24h, 'ip_locked' => $ip_locked, 'ml_health' => $ml ? $ml->is_healthy() : false, 'llm_enabled' => $llm ? $llm->is_enabled() : false );
	}

	private function get_chart_data(): array {
		global $wpdb;
		$table = $wpdb->prefix . 'sids_logs';
		$days  = 30;
		$since = gmdate( 'Y-m-d 00:00:00', strtotime( "-{$days} days" ) );
		$rows  = $wpdb->get_results( "SELECT DATE(time) AS d, severity, COUNT(*) AS c FROM {$table} WHERE time >= '{$since}' GROUP BY DATE(time), severity ORDER BY d ASC" ); // phpcs:ignore
		$labels = $severe = $medium = $low = array();
		for ( $i = $days; $i >= 0; $i-- ) {
			$d = gmdate( 'Y-m-d', strtotime( "-{$i} days" ) );
			$labels[] = gmdate( 'M j', strtotime( $d ) );
			$severe[ $d ] = $medium[ $d ] = $low[ $d ] = 0;
		}
		foreach ( $rows as $r ) {
			if ( ! isset( $severe[ $r->d ] ) ) { continue; }
			$sev = (int) $r->severity;
			if ( $sev >= 8 ) { $severe[ $r->d ] += (int) $r->c; }
			elseif ( $sev >= 4 ) { $medium[ $r->d ] += (int) $r->c; }
			else { $low[ $r->d ] += (int) $r->c; }
		}
		return array( 'labels' => $labels, 'severe' => array_values( $severe ), 'medium' => array_values( $medium ), 'low' => array_values( $low ) );
	}

	public function render_forensics_page(): void {
		if ( ! current_user_can( self::REQUIRED_CAP ) ) { return; }
		$id = isset( $_GET['id'] ) ? (int) $_GET['id'] : 0; // phpcs:ignore
		if ( $id <= 0 ) {
			echo '<div class="wrap"><p>' . esc_html__( 'Invalid ID.', 'smart-ids' ) . '</p></div>';
			return;
		}

		echo '<div class="wrap smart-ids-wrap" data-sids-forensics="' . esc_attr( $id ) . '">';
		echo '<h1>🔬 ' . esc_html__( 'XAI Forensics Lab', 'smart-ids' ) . '</h1>';
		$this->render_health_strip();
		echo '<p><a href="' . esc_url( add_query_arg( array( 'page' => self::MENU_SLUG, 'tab' => 'layer3' ), admin_url( 'admin.php' ) ) ) . '">← ' . esc_html__( 'Back to XAI Lab', 'smart-ids' ) . '</a></p>';

		// ── Header card (loaded by JS from /forensics-detail) ──
		echo '<div class="sids-forensics-header" data-sids-forensics-header>';
		echo '<div class="sids-forensics-loading"><em>' . esc_html__( 'Loading forensic record…', 'smart-ids' ) . '</em></div>';
		echo '</div>';

		// ── Decision-rule diagram with the fired branch highlighted ──
		echo '<div class="sids-section">';
		echo '<h3>📜 ' . esc_html__( 'Decision Rule', 'smart-ids' ) . '</h3>';
		echo '<p class="description">' . esc_html__( 'The locked rule fires deterministically. The branch that produced this file\'s verdict is highlighted.', 'smart-ids' ) . '</p>';
		echo '<table class="sids-rule-table" data-sids-forensics-rules><tr><td><em>' . esc_html__( 'Loading…', 'smart-ids' ) . '</em></td></tr></table>';
		echo '<p class="sids-forensics-route-summary" data-sids-forensics-route-summary></p>';
		echo '</div>';

		// ── 58-feature radar (48 base + 10 WP-domain trust signals) ──
		echo '<div class="sids-section">';
		echo '<div class="sids-section-header">';
		echo '<h3>📊 ' . esc_html__( '58-feature vector', 'smart-ids' ) . '</h3>';
		echo '<div class="sids-radar-controls">';
		echo '<button type="button" class="sids-chip active" data-sids-radar-view="grouped">' . esc_html__( 'Grouped (11 buckets)', 'smart-ids' ) . '</button>';
		echo '<button type="button" class="sids-chip" data-sids-radar-view="full">' . esc_html__( 'All 58 features', 'smart-ids' ) . '</button>';
		echo '<button type="button" class="button" data-sids-ml-rerun>🧠 ' . esc_html__( 'Re-run ML', 'smart-ids' ) . '</button>';
		echo '<span class="sids-ml-rerun-result" data-sids-ml-rerun-result></span>';
		echo '</div>';
		echo '</div>';
		echo '<div class="sids-radar-wrap"><canvas data-sids-forensics-radar height="280"></canvas></div>';
		echo '<div class="sids-feature-table" data-sids-forensics-features><em>' . esc_html__( 'Awaiting feature vector…', 'smart-ids' ) . '</em></div>';
		echo '</div>';

		// ── LLM reasoning ──
		echo '<div class="sids-section">';
		echo '<div class="sids-section-header">';
		echo '<h3>🤖 ' . esc_html__( 'LLM Intelligence Report', 'smart-ids' ) . '</h3>';
		echo '<button type="button" class="button" data-sids-llm-rerun>' . esc_html__( 'Re-run LLM', 'smart-ids' ) . '</button>';
		echo '</div>';
		echo '<div class="sids-llm-panel" data-sids-forensics-llm><em>' . esc_html__( 'Loading…', 'smart-ids' ) . '</em></div>';
		echo '</div>';

		// ── Code viewer ──
		echo '<div class="sids-section">';
		echo '<h3>📄 ' . esc_html__( 'Quarantined content', 'smart-ids' ) . '</h3>';
		echo '<div class="sids-code-viewer" data-sids-forensics-code><em>' . esc_html__( 'Loading…', 'smart-ids' ) . '</em></div>';
		echo '</div>';

		// ── Actions ──
		$rest_url = rest_url( 'smart-ids/v1/quarantine' );
		$nonce    = wp_create_nonce( 'wp_rest' );
		echo '<div class="sids-section">';
		echo '<h3>⚙️ ' . esc_html__( 'Actions', 'smart-ids' ) . '</h3>';
		echo '<button class="button sids-btn-primary sids-action-release" data-id="' . esc_attr( $id ) . '" data-url="' . esc_url( $rest_url . '/' . $id . '/release' ) . '" data-nonce="' . esc_attr( $nonce ) . '">' . esc_html__( 'Restore file', 'smart-ids' ) . '</button> ';
		echo '<button class="button sids-btn-danger sids-action-purge" data-id="' . esc_attr( $id ) . '" data-url="' . esc_url( $rest_url . '/' . $id . '/purge' ) . '" data-nonce="' . esc_attr( $nonce ) . '">' . esc_html__( 'Permanently delete', 'smart-ids' ) . '</button>';
		echo '</div>';

		echo '</div>';
	}

	public function enqueue_assets( string $hook ): void {
		if ( strpos( $hook, self::MENU_SLUG ) === false && strpos( $hook, self::FORENSICS_SLUG ) === false ) {
			return;
		}
		wp_enqueue_style( 'smart-ids-admin-css', plugin_dir_url( __FILE__ ) . 'assets/smart-ids-admin.css', array(), SMART_IDS_VERSION );
		wp_enqueue_style( 'datatables-css', 'https://cdn.datatables.net/1.13.7/css/jquery.dataTables.min.css', array(), '1.13.7' );
		
		wp_enqueue_script( 'wp-api' );
		wp_enqueue_script( 'chart-js', 'https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js', array(), '4.4.1', true );
		wp_enqueue_script( 'datatables-js', 'https://cdn.datatables.net/1.13.7/js/jquery.dataTables.min.js', array( 'jquery' ), '1.13.7', true );
		
		wp_enqueue_script( 'smart-ids-admin-js', plugin_dir_url( __FILE__ ) . 'assets/smart-ids-admin.js', array( 'wp-api', 'chart-js', 'jquery', 'datatables-js' ), SMART_IDS_VERSION, true );
		
		$chart_data = $this->get_chart_data();
		wp_add_inline_script( 'smart-ids-admin-js', 'window.sidsChartData = ' . wp_json_encode( $chart_data ) . ';', 'before' );

		// Hand the admin-chosen display timezone to JS for the live header clock.
		// We pass the zone's current UTC offset (seconds) + a label rather than
		// an IANA name so the clock works for offset-only zones too and needs no
		// Intl dependency. Offset is fixed at page load (fine — DST shifts are
		// rare and a daily reload re-reads it).
		$disp_tz   = Smart_IDS_Utils::display_timezone();
		$tz_offset = ( new DateTime( 'now', $disp_tz ) )->getOffset();
		wp_add_inline_script(
			'smart-ids-admin-js',
			'window.SIDS_TZ = ' . wp_json_encode( array( 'offset' => $tz_offset, 'label' => $disp_tz->getName() ) ) . ';',
			'before'
		);
	}

	public function admin_bar_badge( $wp_admin_bar ): void {
		global $wpdb;
		$table = $wpdb->prefix . 'sids_blocklist';
		$count = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table} WHERE status IN ('quarantined','pending_block','pending_quarantine','llm_confirmed_malicious')" ); // phpcs:ignore
		if ( $count <= 0 ) { return; }
		$wp_admin_bar->add_node( array( 'id' => 'smart-ids-pending', 'title' => '<span style="background:#ff3366;color:#fff;border-radius:50%;padding:0 6px;font-size:11px;font-weight:700">' . esc_html( $count ) . '</span>', 'href' => add_query_arg( array( 'page' => self::MENU_SLUG, 'tab' => 'layer3' ), admin_url( 'admin.php' ) ), 'meta' => array( 'title' => __( 'Smart-IDS: pending review items', 'smart-ids' ) ) ) );
	}

	public function handle_export_csv(): void {
		if ( ! current_user_can( self::REQUIRED_CAP ) || ! check_admin_referer( 'smart_ids_export_csv', 'sids_export_nonce' ) ) { wp_die( esc_html__( 'Unauthorized.', 'smart-ids' ) ); }
		global $wpdb;
		$table = $wpdb->prefix . 'sids_blocklist';
		$rows  = $wpdb->get_results( "SELECT * FROM {$table} ORDER BY created_at DESC LIMIT 10000" ); // phpcs:ignore
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename=smart-ids-blocklist-' . gmdate( 'Y-m-d' ) . '.csv' );
		$out = fopen( 'php://output', 'w' );
		fputcsv( $out, array( 'id', 'file_path', 'file_hash', 'status', 'rf_score', 'ng_score', 'ip_address', 'decision', 'created_at' ) );
		foreach ( $rows as $r ) { fputcsv( $out, array( $r->id, $r->file_path, $r->file_hash, $r->status, $r->rf_score, $r->ng_score, $r->ip_address, $r->decision, $r->created_at ) ); }
		fclose( $out );
		exit;
	}

	public function handle_export_json(): void {
		if ( ! current_user_can( self::REQUIRED_CAP ) || ! check_admin_referer( 'smart_ids_export_json', 'sids_export_nonce_json' ) ) { wp_die( esc_html__( 'Unauthorized.', 'smart-ids' ) ); }
		$table = isset( $_POST['sids_table'] ) ? sanitize_key( wp_unslash( $_POST['sids_table'] ) ) : 'sids_logs'; // phpcs:ignore
		$limit = isset( $_POST['sids_limit'] ) ? (int) $_POST['sids_limit'] : 1000; // phpcs:ignore
		$limit = max( 1, min( 10000, $limit ) );
		global $wpdb;
		$safe_table = $wpdb->prefix . $table;
		$rows       = $wpdb->get_results( "SELECT * FROM {$safe_table} ORDER BY id DESC LIMIT {$limit}" ); // phpcs:ignore
		header( 'Content-Type: application/json; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename=smart-ids-' . $table . '-' . gmdate( 'Y-m-d' ) . '.json' );
		echo wp_json_encode( $rows, JSON_PRETTY_PRINT );
		exit;
	}

	public function handle_maintenance(): void {
		if ( ! current_user_can( self::REQUIRED_CAP ) || ! check_admin_referer( 'smart_ids_maintenance', 'sids_maintenance_nonce' ) ) { wp_die( esc_html__( 'Unauthorized.', 'smart-ids' ) ); }
		$task = isset( $_POST['sids_task'] ) ? sanitize_key( wp_unslash( $_POST['sids_task'] ) ) : ''; // phpcs:ignore
		switch ( $task ) {
			case 'redeploy_interceptor':
				$interceptor = Smart_IDS::instance()->get_interceptor();
				$result = $interceptor ? $interceptor->deploy() : false;
				add_settings_error( 'smart_ids_admin', 'redeploy', $result ? __( 'Layer 0 redeployed.', 'smart-ids' ) : __( 'Layer 0 redeploy failed.', 'smart-ids' ), $result ? 'success' : 'error' );
				$notif = Smart_IDS::instance()->get_notifications();
				if ( $notif ) {
					$notif->notify_event(
						'layer0_redeploy',
						$result ? 'ok' : 'fail',
						__( 'Layer 0 interceptor redeployed', 'smart-ids' ),
						sprintf( __( "An admin redeployed the Layer 0 interceptor from the dashboard.\n\nResult: %s\nUser ID: %d", 'smart-ids' ), $result ? 'success' : 'FAILED', get_current_user_id() )
					);
				}
				break;
			case 'clear_cache':
				global $wpdb;
				$wpdb->query( "TRUNCATE TABLE {$wpdb->prefix}sids_verdict_cache" ); // phpcs:ignore
				$cache_file = WP_CONTENT_DIR . '/smart-ids-data/verdict_cache.json';
				if ( file_exists( $cache_file ) ) { @unlink( $cache_file ); }
				add_settings_error( 'smart_ids_admin', 'cache_cleared', __( 'Verdict cache cleared.', 'smart-ids' ), 'success' );
				break;
			case 'flush_all':
				// SAFE FLUSH: restore all quarantined files to their original
				// paths, then clear caches and IP locks. Does NOT delete any
				// files. Does NOT touch Layer 0 deployment.
				// (For permanent quarantine deletion use the 'purge_quarantine'
				// task — that one is destructive and confirmed separately.)
				global $wpdb;
				$messages = array();

				// 1. Restore every quarantined file to its original location.
				$restore_stats = array( 'restored' => 0, 'missing' => 0, 'scanned' => 0 );
				if ( class_exists( 'Smart_IDS_Quarantine' ) ) {
					$restore_stats = Smart_IDS_Quarantine::restore_all();
				}
				$messages[] = sprintf(
					/* translators: 1: restored, 2: missing, 3: total */
					__( 'Restored %1$d/%3$d quarantined files (%2$d had no backup).', 'smart-ids' ),
					$restore_stats['restored'], $restore_stats['missing'], $restore_stats['scanned']
				);

				// 2. Mark every blocklist entry as released so future requests pass.
				$released = (int) $wpdb->query( "UPDATE {$wpdb->prefix}sids_blocklist SET status = 'released' WHERE status != 'released'" ); // phpcs:ignore
				$messages[] = sprintf( __( 'Released %d blocklist entries.', 'smart-ids' ), $released );

				// 3. Clear the verdict cache so previously-classified hashes get re-evaluated.
				$wpdb->query( "TRUNCATE TABLE {$wpdb->prefix}sids_verdict_cache" ); // phpcs:ignore
				$messages[] = __( 'Verdict cache truncated.', 'smart-ids' );

				// 4. Truncate IP lockouts.
				$wpdb->query( "TRUNCATE TABLE {$wpdb->prefix}sids_ip_blocks" ); // phpcs:ignore
				$messages[] = __( 'IP block list truncated.', 'smart-ids' );

				// 5. Re-sync Layer 0 flat files so the prepend reflects the cleared state.
				//    Also re-deploys Layer 0 in case the prepend / config / .htaccess
				//    were deleted by the old, broken purge_all behaviour.
				$interceptor = Smart_IDS::instance()->get_interceptor();
				if ( $interceptor ) {
					$interceptor->deploy(); // idempotent — re-creates missing prepend/config/htaccess
					$interceptor->sync_blocklist_json();
					$interceptor->sync_verdict_cache_json();
					$messages[] = __( 'Layer 0 re-deployed and flat-file caches re-synced.', 'smart-ids' );
				}

				add_settings_error( 'smart_ids_admin', 'flushed', implode( ' ', $messages ), 'success' );
				break;

			case 'purge_quarantine':
				// DESTRUCTIVE: permanently delete every .smartids-quarantine shadow file.
				// Originals are NOT restored (they're already gone — that's what quarantine
				// did when it moved them). Use only when you've confirmed the quarantined
				// files are real malware you don't want recoverable.
				$purge_stats = array( 'purged' => 0, 'missing' => 0, 'scanned' => 0 );
				if ( class_exists( 'Smart_IDS_Quarantine' ) ) {
					$purge_stats = Smart_IDS_Quarantine::purge_all_quarantined();
				}
				add_settings_error(
					'smart_ids_admin',
					'purged',
					sprintf(
						/* translators: 1: purged, 2: missing, 3: total */
						__( 'Permanently deleted %1$d/%3$d quarantine shadows (%2$d already missing).', 'smart-ids' ),
						$purge_stats['purged'], $purge_stats['missing'], $purge_stats['scanned']
					),
					'success'
				);
				break;
			case 'uninstall':
				Smart_IDS::uninstall();
				add_settings_error( 'smart_ids_admin', 'uninstalled', __( 'Smart-IDS has been uninstalled. Deactivate and delete the plugin.', 'smart-ids' ), 'success' );
				break;
			default:
				add_settings_error( 'smart_ids_admin', 'unknown', __( 'Unknown task.', 'smart-ids' ), 'error' );
		}
		$redirect = add_query_arg( array( 'page' => self::MENU_SLUG, 'tab' => 'admin', 'settings-updated' => 'true' ), admin_url( 'admin.php' ) );
		wp_safe_redirect( $redirect );
		exit;
	}
}
