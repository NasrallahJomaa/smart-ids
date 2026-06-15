<?php
/**
 * Smart-IDS Settings
 *
 * @package Smart_IDS
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Smart_IDS_Settings {

	private static $instance = null;

	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	public function init(): void {
		add_action( 'admin_init', array( $this, 'register_settings' ) );
	}

	public function register_settings(): void {
		register_setting( 'smart_ids_settings_group', 'smart_ids_ml_api_url' );
		register_setting( 'smart_ids_settings_group', 'smart_ids_ml_api_key' );
		register_setting( 'smart_ids_settings_group', 'smart_ids_llm_enabled' );
		register_setting( 'smart_ids_settings_group', 'smart_ids_llm_provider', array(
			'sanitize_callback' => array( $this, 'sanitize_provider' ),
		) );
		register_setting( 'smart_ids_settings_group', 'smart_ids_llm_model' );
		register_setting( 'smart_ids_settings_group', 'smart_ids_llm_custom_url' );
		register_setting( 'smart_ids_settings_group', 'smart_ids_llm_analyze_protected' );
		register_setting( 'smart_ids_settings_group', 'smart_ids_llm_timeout', array(
			'sanitize_callback' => function ( $v ) { return max( 5, min( 180, (int) $v ) ); },
		) );
		register_setting( 'smart_ids_settings_group', 'smart_ids_llm_api_key_input', array(
			'sanitize_callback' => array( $this, 'sanitize_llm_api_key' ),
		) );
		register_setting( 'smart_ids_settings_group', 'smart_ids_fim_cron_mode' );
		register_setting( 'smart_ids_settings_group', 'smart_ids_fim_interval_seconds', array(
			'sanitize_callback' => function ( $v ) { return max( 60, min( 86400, (int) $v ) ); },
		) );
		register_setting( 'smart_ids_settings_group', 'smart_ids_iptables_enabled' );
		register_setting( 'smart_ids_settings_group', 'smart_ids_magika_bin' );
		register_setting( 'smart_ids_settings_group', 'smart_ids_notify_email', array(
			'sanitize_callback' => array( $this, 'sanitize_notify_email' ),
		) );
		register_setting( 'smart_ids_settings_group', 'smart_ids_notify_events', array(
			'sanitize_callback' => array( $this, 'sanitize_notify_events' ),
		) );

		// ── Brute-force protection (admin-tunable) ──
		register_setting( 'smart_ids_settings_group', 'smart_ids_bf_threshold', array(
			'sanitize_callback' => function ( $v ) { return max( 1, min( 50, (int) $v ) ); },
		) );
		register_setting( 'smart_ids_settings_group', 'smart_ids_bf_lockout_min', array(
			'sanitize_callback' => function ( $v ) { return max( 1, min( 60 * 24 * 365, (int) $v ) ); },
		) );
		register_setting( 'smart_ids_settings_group', 'smart_ids_bf_admin_penalty', array(
			'sanitize_callback' => function ( $v ) { return max( 1, min( 20, (int) $v ) ); },
		) );
		register_setting( 'smart_ids_settings_group', 'smart_ids_bf_skip_private' );
		register_setting( 'smart_ids_settings_group', 'smart_ids_block_requires_confirm' );
		register_setting( 'smart_ids_settings_group', 'smart_ids_timezone', array(
			'sanitize_callback' => array( $this, 'sanitize_timezone' ),
		) );

		add_settings_section( 'smart_ids_ml_section', __( 'ML Engine', 'smart-ids' ), '__return_null', 'smart-ids-settings' );
		add_settings_field( 'smart_ids_ml_api_url', __( 'API URL', 'smart-ids' ), array( $this, 'render_ml_url_field' ), 'smart-ids-settings', 'smart_ids_ml_section' );
		add_settings_field( 'smart_ids_ml_api_key', __( 'API Key', 'smart-ids' ), array( $this, 'render_ml_key_field' ), 'smart-ids-settings', 'smart_ids_ml_section' );

		add_settings_section( 'smart_ids_llm_section', __( 'LLM (Gray-Zone Tiebreaker)', 'smart-ids' ), '__return_null', 'smart-ids-settings' );
		add_settings_field( 'smart_ids_llm_enabled', __( 'Enable LLM', 'smart-ids' ), array( $this, 'render_checkbox_field' ), 'smart-ids-settings', 'smart_ids_llm_section', array( 'label_for' => 'smart_ids_llm_enabled' ) );
		add_settings_field( 'smart_ids_llm_provider', __( 'Provider', 'smart-ids' ), array( $this, 'render_provider_field' ), 'smart-ids-settings', 'smart_ids_llm_section' );
		add_settings_field( 'smart_ids_llm_model', __( 'Model (override)', 'smart-ids' ), array( $this, 'render_llm_model_field' ), 'smart-ids-settings', 'smart_ids_llm_section' );
		add_settings_field( 'smart_ids_llm_custom_url', __( 'Custom Endpoint URL', 'smart-ids' ), array( $this, 'render_llm_custom_url_field' ), 'smart-ids-settings', 'smart_ids_llm_section' );
		add_settings_field( 'smart_ids_llm_api_key_input', __( 'API Key', 'smart-ids' ), array( $this, 'render_llm_key_field' ), 'smart-ids-settings', 'smart_ids_llm_section' );
		add_settings_field( 'smart_ids_llm_analyze_protected', __( 'Allow LLM on protected files', 'smart-ids' ), array( $this, 'render_llm_protected_field' ), 'smart-ids-settings', 'smart_ids_llm_section', array( 'label_for' => 'smart_ids_llm_analyze_protected' ) );
		add_settings_field( 'smart_ids_llm_timeout', __( 'LLM request timeout (seconds)', 'smart-ids' ), array( $this, 'render_llm_timeout_field' ), 'smart-ids-settings', 'smart_ids_llm_section' );

		add_settings_section( 'smart_ids_notify_section', __( 'Notifications', 'smart-ids' ), array( $this, 'render_notify_section_intro' ), 'smart-ids-settings' );
		add_settings_field( 'smart_ids_notify_email', __( 'Alert Recipient', 'smart-ids' ), array( $this, 'render_notify_email_field' ), 'smart-ids-settings', 'smart_ids_notify_section' );
		add_settings_field( 'smart_ids_notify_events', __( 'Email me on these events', 'smart-ids' ), array( $this, 'render_notify_events_field' ), 'smart-ids-settings', 'smart_ids_notify_section' );

		add_settings_section( 'smart_ids_bf_section', __( 'Brute-Force Protection', 'smart-ids' ), array( $this, 'render_bf_section_intro' ), 'smart-ids-settings' );
		add_settings_field( 'smart_ids_bf_threshold',     __( 'Failed attempts before lockout', 'smart-ids' ),    array( $this, 'render_bf_threshold_field' ),     'smart-ids-settings', 'smart_ids_bf_section' );
		add_settings_field( 'smart_ids_bf_lockout_min',   __( 'Lockout duration (minutes)', 'smart-ids' ),        array( $this, 'render_bf_lockout_field' ),       'smart-ids-settings', 'smart_ids_bf_section' );
		add_settings_field( 'smart_ids_bf_admin_penalty', __( 'Admin-account penalty multiplier', 'smart-ids' ),  array( $this, 'render_bf_admin_penalty_field' ), 'smart-ids-settings', 'smart_ids_bf_section' );
		add_settings_field( 'smart_ids_bf_skip_private',  __( 'Skip private/reserved IPs', 'smart-ids' ),         array( $this, 'render_bf_skip_private_field' ),  'smart-ids-settings', 'smart_ids_bf_section', array( 'label_for' => 'smart_ids_bf_skip_private' ) );

		add_settings_section( 'smart_ids_decision_section', __( 'Decision Engine', 'smart-ids' ), array( $this, 'render_decision_section_intro' ), 'smart-ids-settings' );
		add_settings_field( 'smart_ids_block_requires_confirm', __( 'Require admin confirmation for ML blocks', 'smart-ids' ), array( $this, 'render_block_confirm_field' ), 'smart-ids-settings', 'smart_ids_decision_section', array( 'label_for' => 'smart_ids_block_requires_confirm' ) );

		add_settings_section( 'smart_ids_advanced_section', __( 'Advanced', 'smart-ids' ), '__return_null', 'smart-ids-settings' );
		add_settings_field( 'smart_ids_iptables_enabled', __( 'Enable iptables Layer B', 'smart-ids' ), array( $this, 'render_checkbox_field' ), 'smart-ids-settings', 'smart_ids_advanced_section', array( 'label_for' => 'smart_ids_iptables_enabled' ) );
		add_settings_field( 'smart_ids_magika_bin', __( 'Magika CLI Path', 'smart-ids' ), array( $this, 'render_magika_field' ), 'smart-ids-settings', 'smart_ids_advanced_section' );
		add_settings_field( 'smart_ids_fim_cron_mode',        __( 'FIM Cron Mode', 'smart-ids' ),     array( $this, 'render_cron_mode_field' ),     'smart-ids-settings', 'smart_ids_advanced_section' );
		add_settings_field( 'smart_ids_fim_interval_seconds', __( 'FIM Scan Interval', 'smart-ids' ), array( $this, 'render_fim_interval_field' ), 'smart-ids-settings', 'smart_ids_advanced_section' );

		add_settings_section( 'smart_ids_display_section', __( 'Display', 'smart-ids' ), array( $this, 'render_display_section_intro' ), 'smart-ids-settings' );
		add_settings_field( 'smart_ids_timezone', __( 'Timezone', 'smart-ids' ), array( $this, 'render_timezone_field' ), 'smart-ids-settings', 'smart_ids_display_section', array( 'label_for' => 'smart_ids_timezone' ) );

		add_settings_section( 'smart_ids_maintenance_section', __( 'Maintenance des journaux', 'smart-ids' ), array( $this, 'render_maintenance_section' ), 'smart-ids-settings' );
	}

	public function render_display_section_intro(): void {
		echo '<p class="description">' . esc_html__( 'How Smart-IDS shows times across the dashboard (Live Activity, Live PHP Traffic, C2, threat details). This is display-only — stored log timestamps are not altered.', 'smart-ids' ) . '</p>';
	}

	public function render_timezone_field(): void {
		$current = (string) get_option( 'smart_ids_timezone', '' );
		echo '<select name="smart_ids_timezone" id="smart_ids_timezone">';
		echo '<option value="" ' . selected( $current, '', false ) . '>' . esc_html__( 'Use WordPress timezone', 'smart-ids' ) . '</option>';
		foreach ( timezone_identifiers_list() as $tz ) {
			echo '<option value="' . esc_attr( $tz ) . '" ' . selected( $current, $tz, false ) . '>' . esc_html( $tz ) . '</option>';
		}
		echo '</select>';
		$wp_tz = wp_timezone_string();
		echo '<p class="description">' . sprintf(
			/* translators: %s: WordPress configured timezone */
			esc_html__( 'Default follows WordPress (%s). Pick a zone like "Africa/Tunis" to show all Smart-IDS times in your local time.', 'smart-ids' ),
			esc_html( $wp_tz ?: 'UTC' )
		) . '</p>';
	}

	/**
	 * Accept only an empty string (= follow WordPress) or a valid IANA
	 * timezone identifier; reject anything else back to empty.
	 */
	public function sanitize_timezone( $value ): string {
		$value = is_string( $value ) ? trim( $value ) : '';
		if ( '' === $value ) {
			return '';
		}
		return in_array( $value, timezone_identifiers_list(), true ) ? $value : '';
	}

	public function render_llm_timeout_field(): void {
		$v = (int) get_option( 'smart_ids_llm_timeout', 60 );
		echo '<input type="number" name="smart_ids_llm_timeout" value="' . esc_attr( $v ) . '" min="5" max="180" class="small-text" />';
		echo ' <span class="description">' . esc_html__( 'Default: 60. Free-tier providers (OpenRouter/Groq free models) often take 40-60s on cold starts. Bump to 90-120s if you keep hitting timeouts. Hard cap: 180s (3 minutes).', 'smart-ids' ) . '</span>';
	}

	public function render_llm_protected_field(): void {
		$v = (bool) get_option( 'smart_ids_llm_analyze_protected', false );
		echo '<label><input type="checkbox" id="smart_ids_llm_analyze_protected" name="smart_ids_llm_analyze_protected" value="1" ' . checked( $v, true, false ) . ' /> ';
		echo esc_html__( 'Send wp-config / wp-load / .htaccess / .env / our own plugin files to the LLM for analysis when they drift.', 'smart-ids' ) . '</label>';
		echo '<p class="description sids-warn-text">' . esc_html__(
			'⚠ Security trade-off: even with credential redaction, the LLM provider will see your wp-config STRUCTURE (table prefix, custom defines, plugin paths). The provider could theoretically log it. Only enable if you trust your LLM provider and need the LLM\'s second opinion on protected-file drift.',
			'smart-ids'
		) . '</p>';
		echo '<p class="description">' . esc_html__(
			'Default: off. Content sent to the LLM is always passed through redact_credentials() — DB password, AUTH_KEYS, SMTP password, API tokens are replaced with ***REDACTED*** before the prompt is built.',
			'smart-ids'
		) . '</p>';
	}

	public function render_notify_section_intro(): void {
		echo '<p class="description">' . esc_html__(
			'Decide which Smart-IDS events trigger an email. Throttled to 1 email per event-type per file path per hour to keep your inbox manageable.',
			'smart-ids'
		) . '</p>';
	}

	public function render_notify_events_field(): void {
		$cfg = get_option( 'smart_ids_notify_events', null );
		if ( ! is_array( $cfg ) ) {
			$cfg = Smart_IDS_Notifications::default_event_config();
		}
		echo '<div class="sids-notify-grid">';
		foreach ( Smart_IDS_Notifications::NOTIFY_EVENTS as $group_key => $group ) {
			echo '<fieldset class="sids-notify-group sids-notify-group-' . esc_attr( $group_key ) . '">';
			echo '<legend>' . esc_html( $group['label'] ) . '</legend>';
			echo '<p class="description sids-notify-group-desc">' . esc_html( $group['description'] ) . '</p>';
			echo '<ul class="sids-notify-list">';
			foreach ( $group['events'] as $event_key => $meta ) {
				$checked = ! empty( $cfg[ $event_key ] );
				$id      = 'sids-notify-' . esc_attr( $event_key );
				printf(
					'<li><label for="%s"><input type="checkbox" id="%1$s" name="smart_ids_notify_events[%s]" value="1"%s /> %s</label></li>',
					$id,
					esc_attr( $event_key ),
					$checked ? ' checked' : '',
					esc_html( $meta['label'] )
				);
			}
			echo '</ul>';
			// "Select all / none" within this group
			echo '<div class="sids-notify-group-actions">';
			echo '<button type="button" class="button-link sids-notify-toggle-all" data-group="' . esc_attr( $group_key ) . '" data-state="1">' . esc_html__( 'Select all', 'smart-ids' ) . '</button> · ';
			echo '<button type="button" class="button-link sids-notify-toggle-all" data-group="' . esc_attr( $group_key ) . '" data-state="0">' . esc_html__( 'Select none', 'smart-ids' ) . '</button>';
			echo '</div>';
			echo '</fieldset>';
		}
		echo '</div>';
		echo '<script>
			document.querySelectorAll(".sids-notify-toggle-all").forEach(function(b){
				b.addEventListener("click", function(){
					var grp = b.dataset.group;
					var v = b.dataset.state === "1";
					document.querySelectorAll(".sids-notify-group-" + grp + " input[type=checkbox]").forEach(function(c){ c.checked = v; });
				});
			});
		</script>';
	}

	public function sanitize_notify_events( $value ): array {
		$out = array();
		// Initialize every known key to false (unchecked checkboxes don't POST).
		foreach ( Smart_IDS_Notifications::NOTIFY_EVENTS as $group ) {
			foreach ( $group['events'] as $key => $meta ) {
				$out[ $key ] = false;
			}
		}
		if ( ! is_array( $value ) ) {
			return $out;
		}
		foreach ( $value as $key => $v ) {
			if ( isset( $out[ $key ] ) ) {
				$out[ $key ] = ! empty( $v );
			}
		}
		return $out;
	}

	public function render_bf_section_intro(): void {
		echo '<p class="description">' . esc_html__(
			'Tunes the wp_login_failed rate limiter. Each non-privileged failure costs 1 attempt; privileged usernames (admin/administrator or any user with manage_options) cost the multiplier. When an IP\'s running total reaches the threshold, the IP is locked out for the configured duration.',
			'smart-ids'
		) . '</p>';
	}

	public function render_bf_threshold_field(): void {
		$v = (int) get_option( 'smart_ids_bf_threshold', 5 );
		echo '<input type="number" name="smart_ids_bf_threshold" value="' . esc_attr( $v ) . '" min="1" max="50" class="small-text" />';
		echo ' <span class="description">' . esc_html__( 'Default: 5. Range: 1–50.', 'smart-ids' ) . '</span>';
	}

	public function render_bf_lockout_field(): void {
		$v = (int) get_option( 'smart_ids_bf_lockout_min', 60 );
		echo '<input type="number" name="smart_ids_bf_lockout_min" value="' . esc_attr( $v ) . '" min="1" max="525600" class="small-text" />';
		echo ' <span class="description">' . esc_html__( 'Default: 60 minutes. Maximum: 1 year.', 'smart-ids' ) . '</span>';
	}

	public function render_bf_admin_penalty_field(): void {
		$v = (int) get_option( 'smart_ids_bf_admin_penalty', 3 );
		echo '<input type="number" name="smart_ids_bf_admin_penalty" value="' . esc_attr( $v ) . '" min="1" max="20" class="small-text" />';
		echo ' <span class="description">' . esc_html__( 'Default: 3. With threshold=5 and multiplier=3, two admin-username failures already lock the IP out.', 'smart-ids' ) . '</span>';
	}

	public function render_bf_skip_private_field(): void {
		$v = (bool) get_option( 'smart_ids_bf_skip_private', true );
		echo '<label><input type="checkbox" id="smart_ids_bf_skip_private" name="smart_ids_bf_skip_private" value="1" ' . checked( $v, true, false ) . ' /> ';
		echo esc_html__( 'Skip private/reserved IPs (loopback, 10.x, 192.168.x, 172.16/12 — typical Docker/LAN traffic).', 'smart-ids' ) . '</label>';
		echo '<p class="description">' . esc_html__(
			'On (default): safer for production behind a real reverse proxy. Off: required if you want to test brute force from a Docker container or LAN, since the request IP will look private.',
			'smart-ids'
		) . '</p>';
	}

	public function render_decision_section_intro(): void {
		echo '<p class="description">' . esc_html__(
			"Controls what happens when the ML engine returns a high-confidence \"malicious\" verdict. By default Smart-IDS auto-quarantines the file (moves it to an encoded shadow and unlinks the original) so an attacker cannot keep hitting it. Enable the option below if you'd rather review every block decision before the file leaves its original path.",
			'smart-ids'
		) . '</p>';
	}

	public function render_block_confirm_field(): void {
		$on = (bool) get_option( 'smart_ids_block_requires_confirm', false );
		echo '<label><input type="checkbox" id="smart_ids_block_requires_confirm" name="smart_ids_block_requires_confirm" value="1" ' . checked( $on, true, false ) . ' /> ';
		echo esc_html__( 'Hold blocked files for admin confirmation instead of quarantining immediately.', 'smart-ids' ) . '</label>';
		echo '<p class="description">' . esc_html__(
			"Default: off. When on, an ML_BLOCK verdict still records the file in the blocklist (so Layer 0 returns 404 for any HTTP request to it) but leaves the original on disk for inspection. You then click \"⚠ Confirm block\" or \"↩ Release\" from the Action Required table. Trade-off: a moment longer for an attacker to attempt local exploitation, in exchange for human-in-the-loop control over every removal.",
			'smart-ids'
		) . '</p>';
	}

	public function sanitize_provider( $value ) {
		$value = sanitize_key( $value );
		$providers = array_keys( Smart_IDS_LLM_Client::PROVIDERS );
		return in_array( $value, $providers, true ) ? $value : 'openrouter';
	}

	public function sanitize_llm_api_key( $value ) {
		$plain = trim( (string) $value );
		// Empty input means "leave key unchanged".
		if ( '' === $plain ) {
			return get_option( 'smart_ids_llm_api_key_enc', '' );
		}
		// Sentinel string returned when the masked value is re-submitted unchanged.
		if ( false !== strpos( $plain, '*' ) ) {
			return get_option( 'smart_ids_llm_api_key_enc', '' );
		}
		$client = Smart_IDS::instance()->get_module( 'Smart_IDS_LLM_Client' );
		if ( ! $client ) {
			return get_option( 'smart_ids_llm_api_key_enc', '' );
		}
		$enc = $client->encrypt_api_key( $plain );
		if ( '' === $enc ) {
			add_settings_error( 'smart_ids_llm_api_key_input', 'enc_fail', __( 'Failed to encrypt API key (openssl missing?). Key not saved.', 'smart-ids' ) );
			return get_option( 'smart_ids_llm_api_key_enc', '' );
		}
		update_option( 'smart_ids_llm_api_key_enc', $enc, false );
		// Don't store the raw input; we route the value through _enc instead.
		return '';
	}

	public function render_ml_url_field(): void {
		$value = get_option( 'smart_ids_ml_api_url', 'http://smart-ids-ml-engine:5000/analyze' );
		echo '<input type="url" name="smart_ids_ml_api_url" value="' . esc_attr( $value ) . '" class="regular-text" />';
	}

	public function render_ml_key_field(): void {
		$value = get_option( 'smart_ids_ml_api_key', '' );
		echo '<input type="password" name="smart_ids_ml_api_key" value="' . esc_attr( $value ) . '" class="regular-text" autocomplete="off" />';
	}

	public function render_provider_field(): void {
		$current = (string) get_option( 'smart_ids_llm_provider', 'openrouter' );
		echo '<select name="smart_ids_llm_provider">';
		foreach ( Smart_IDS_LLM_Client::PROVIDERS as $key => $cfg ) {
			$label = sprintf( '%s%s', $cfg['label'], $cfg['model'] ? ' — ' . $cfg['model'] : '' );
			printf(
				'<option value="%s" %s>%s</option>',
				esc_attr( $key ),
				selected( $current, $key, false ),
				esc_html( $label )
			);
		}
		echo '</select>';
		echo '<p class="description">' . esc_html__( 'All providers share the same OpenAI-compatible chat-completions API.', 'smart-ids' ) . '</p>';
	}

	public function render_llm_model_field(): void {
		$value = (string) get_option( 'smart_ids_llm_model', '' );
		echo '<input type="text" name="smart_ids_llm_model" value="' . esc_attr( $value ) . '" class="regular-text" />';
		echo '<p class="description">' . esc_html__( 'Leave blank to use the provider default.', 'smart-ids' ) . '</p>';
	}

	public function render_llm_custom_url_field(): void {
		$value = (string) get_option( 'smart_ids_llm_custom_url', '' );
		echo '<input type="url" name="smart_ids_llm_custom_url" value="' . esc_attr( $value ) . '" class="regular-text" placeholder="https://your-endpoint/v1/chat/completions" />';
		echo '<p class="description">' . esc_html__( 'Only used when Provider is set to "Custom".', 'smart-ids' ) . '</p>';
	}

	public function render_llm_key_field(): void {
		$client = Smart_IDS::instance()->get_module( 'Smart_IDS_LLM_Client' );
		$mask   = $client ? $client->masked_api_key() : '';
		$placeholder = '' !== $mask ? $mask : __( 'Paste API key', 'smart-ids' );
		echo '<input type="password" name="smart_ids_llm_api_key_input" value="" class="regular-text" autocomplete="off" placeholder="' . esc_attr( $placeholder ) . '" />';
		if ( '' !== $mask ) {
			echo '<p class="description">' . esc_html__( 'A key is stored. Leave blank to keep, or paste a new one to replace.', 'smart-ids' ) . '</p>';
		} else {
			echo '<p class="description">' . esc_html__( 'Encrypted at rest with the WP auth salt. Never logged.', 'smart-ids' ) . '</p>';
		}
	}

	public function render_notify_email_field(): void {
		$value   = (string) get_option( 'smart_ids_notify_email', '' );
		$default = (string) get_option( 'admin_email' );
		echo '<input type="email" name="smart_ids_notify_email" value="' . esc_attr( $value ) . '" class="regular-text" placeholder="' . esc_attr( $default ) . '" />';
		echo '<p class="description">' . esc_html( sprintf(
			/* translators: %s = WordPress admin email used as fallback */
			__( 'Where Smart-IDS alerts are sent. Leave blank to use the WP Administration Email (%s).', 'smart-ids' ),
			$default
		) ) . '</p>';
	}

	public function sanitize_notify_email( $value ) {
		$value = trim( (string) $value );
		if ( '' === $value ) {
			return '';
		}
		$clean = sanitize_email( $value );
		if ( '' === $clean || ! is_email( $clean ) ) {
			add_settings_error( 'smart_ids_notify_email', 'invalid_email', __( 'The alert recipient must be a valid email address. Reverting to fallback (WP admin email).', 'smart-ids' ) );
			return '';
		}
		return $clean;
	}

	public function render_magika_field(): void {
		$value = (string) get_option( 'smart_ids_magika_bin', '' );
		echo '<input type="text" name="smart_ids_magika_bin" value="' . esc_attr( $value ) . '" class="regular-text" placeholder="/usr/local/bin/magika" />';
		echo '<p class="description">' . esc_html__( 'Path to the Magika CLI for upload scanning. Leave blank to use the MIME-allowlist fallback.', 'smart-ids' ) . '</p>';
	}

	public function render_cron_mode_field(): void {
		$value = (string) get_option( 'smart_ids_fim_cron_mode', 'system_cron' );
		$choices = array(
			'system_cron' => __( 'System cron (recommended) — install the line below in crontab', 'smart-ids' ),
			'wp_cron'     => __( 'WP-Cron (only when no shell access)', 'smart-ids' ),
		);
		echo '<select name="smart_ids_fim_cron_mode">';
		foreach ( $choices as $key => $label ) {
			printf( '<option value="%s" %s>%s</option>', esc_attr( $key ), selected( $value, $key, false ), esc_html( $label ) );
		}
		echo '</select>';
		if ( class_exists( 'Smart_IDS_FIM' ) ) {
			echo '<p class="description"><code>' . esc_html( Smart_IDS_FIM::instance()->get_system_cron_command() ) . '</code></p>';
		}
	}

	public function render_fim_interval_field(): void {
		$value = (int) get_option( 'smart_ids_fim_interval_seconds', 60 );
		$presets = array(
			60    => __( 'Every minute (default — near-realtime drift detection)', 'smart-ids' ),
			300   => __( 'Every 5 minutes', 'smart-ids' ),
			900   => __( 'Every 15 minutes', 'smart-ids' ),
			1800  => __( 'Every 30 minutes', 'smart-ids' ),
			3600  => __( 'Hourly', 'smart-ids' ),
			21600 => __( 'Every 6 hours', 'smart-ids' ),
			86400 => __( 'Daily', 'smart-ids' ),
		);
		echo '<select name="smart_ids_fim_interval_seconds">';
		$matched = false;
		foreach ( $presets as $sec => $label ) {
			$sel = selected( $value, $sec, false );
			if ( $sel ) { $matched = true; }
			printf( '<option value="%d" %s>%s</option>', $sec, $sel, esc_html( $label ) );
		}
		if ( ! $matched ) {
			printf( '<option value="%d" selected>%s</option>', $value, esc_html( sprintf( __( 'Custom: every %d seconds', 'smart-ids' ), $value ) ) );
		}
		echo '</select>';
		echo '<p class="description">' . esc_html__(
			'How often the FIM scanner walks the filesystem looking for drift. Shorter intervals catch a webshell sooner but use more CPU; longer intervals trade off latency for cost. Applies to both system cron (the suggested crontab line above updates automatically) and WP-Cron. Range: 60s to 86400s (24h).',
			'smart-ids'
		) . '</p>';
		if ( class_exists( 'Smart_IDS_FIM' ) ) {
			$next = wp_next_scheduled( 'smart_ids_fim_cron_hook' );
			if ( $next ) {
				echo '<p class="description">' . esc_html__( 'Next WP-Cron run:', 'smart-ids' ) . ' <code>' . esc_html( gmdate( 'Y-m-d H:i:s', $next ) . ' UTC' ) . '</code></p>';
			}
		}
	}

	/**
	 * On-demand log purge. Renders a self-contained widget (no dependency on the
	 * main admin JS bundle) that calls POST /smart-ids/v1/purge-logs. Lets the
	 * admin clear the FIM scanner backlog — which the per-minute scan keeps
	 * regenerating — or delete events older than a chosen period.
	 */
	public function render_maintenance_section(): void {
		global $wpdb;
		$table = $wpdb->prefix . 'sids_logs';
		$total = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table}" ); // phpcs:ignore
		$fim   = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$table} WHERE event_type IN ('FIM_CHECK_A_OLDER_VERSION','FIM_CHECK_A_MISMATCH')" ); // phpcs:ignore
		$nonce = wp_create_nonce( 'wp_rest' );
		$url   = esc_url_raw( rest_url( 'smart-ids/v1/purge-logs' ) );

		echo '<p class="description">' . esc_html__(
			"Le journal d'événements (sids_logs) grossit vite : le scan FIM réenregistre chaque fichier de cœur obsolète à chaque passage. Purgez le journal à la demande — soit uniquement le bruit du scanner FIM, soit les événements plus anciens qu'une période choisie. Action irréversible.",
			'smart-ids'
		) . '</p>';

		echo '<p class="description">' . sprintf(
			/* translators: 1: total log rows, 2: FIM noise rows */
			esc_html__( 'Lignes actuelles : %1$s au total, dont %2$s de bruit FIM (Check-A).', 'smart-ids' ),
			'<strong>' . esc_html( number_format_i18n( $total ) ) . '</strong>',
			'<strong>' . esc_html( number_format_i18n( $fim ) ) . '</strong>'
		) . '</p>';

		echo '<table class="form-table" role="presentation"><tbody>';
		echo '<tr><th scope="row">' . esc_html__( 'Portée', 'smart-ids' ) . '</th><td><select id="sids-purge-scope">';
		echo '<option value="fim_noise">' . esc_html__( 'Bruit du scanner FIM uniquement (Check-A) — recommandé', 'smart-ids' ) . '</option>';
		echo '<option value="all">' . esc_html__( 'Tous les événements', 'smart-ids' ) . '</option>';
		echo '</select></td></tr>';
		echo '<tr><th scope="row">' . esc_html__( 'Période', 'smart-ids' ) . '</th><td><select id="sids-purge-age">';
		echo '<option value="0">' . esc_html__( "Tout (sans limite d'âge)", 'smart-ids' ) . '</option>';
		echo '<option value="1">' . esc_html__( 'Plus vieux que 1 jour', 'smart-ids' ) . '</option>';
		echo '<option value="7">' . esc_html__( 'Plus vieux que 7 jours', 'smart-ids' ) . '</option>';
		echo '<option value="30">' . esc_html__( 'Plus vieux que 30 jours', 'smart-ids' ) . '</option>';
		echo '<option value="90">' . esc_html__( 'Plus vieux que 90 jours', 'smart-ids' ) . '</option>';
		echo '</select></td></tr>';
		echo '</tbody></table>';

		echo '<p><button type="button" class="button button-secondary" id="sids-purge-btn">' . esc_html__( 'Purger maintenant', 'smart-ids' ) . '</button> ';
		echo '<span id="sids-purge-result" class="description" style="margin-left:8px;"></span></p>';

		printf(
			'<script>(function(){var b=document.getElementById("sids-purge-btn");if(!b)return;b.addEventListener("click",function(){var s=document.getElementById("sids-purge-scope").value;var d=parseInt(document.getElementById("sids-purge-age").value,10)||0;var l=s==="all"?"TOUS les événements":"le bruit du scanner FIM";var w=d>0?(" plus vieux que "+d+" jour(s)"):"";if(!window.confirm("Supprimer "+l+w+" du journal ? Action irréversible."))return;var r=document.getElementById("sids-purge-result");r.textContent="Purge en cours…";b.disabled=true;fetch("%s",{method:"POST",headers:{"Content-Type":"application/json","X-WP-Nonce":"%s"},credentials:"same-origin",body:JSON.stringify({scope:s,older_than_days:d})}).then(function(x){return x.json();}).then(function(o){b.disabled=false;if(o&&o.status==="ok"){r.textContent="✓ "+(o.deleted||0).toLocaleString()+" ligne(s) supprimée(s). Restant : "+(o.remaining||0).toLocaleString()+".";}else{r.textContent="✗ Échec : "+((o&&o.message)||"erreur inconnue");}}).catch(function(e){b.disabled=false;r.textContent="✗ Erreur réseau : "+e;});});})();</script>',
			esc_js( $url ),
			esc_js( $nonce )
		);
	}

	public function render_checkbox_field( $args ): void {
		$opt = get_option( $args['label_for'], false );
		echo '<input type="checkbox" id="' . esc_attr( $args['label_for'] ) . '" name="' . esc_attr( $args['label_for'] ) . '" value="1" ' . checked( $opt, true, false ) . ' />';
	}
}
