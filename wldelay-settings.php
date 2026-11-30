<?php
if ( ! defined( 'ABSPATH' ) ) exit;

require_once dirname( __FILE__ ) . '/wldelay-fail2ban.php';

class LDS_Settings {
    /**
     * Default delay value is 1 second
     */
    const _DEFAULT_DELAY_IN_SECONDS = 1;

    /**
     * Default random delay range
     */
    const _DEFAULT_RANDOM_MIN = 1;
    const _DEFAULT_RANDOM_MAX = 5;

    /**
     * Default email notification threshold
     */
    const _DEFAULT_EMAIL_THRESHOLD = 5;

    /**
     * Default email cooldown (minutes between site-wide emails)
     */
    const _DEFAULT_EMAIL_COOLDOWN = 5;

    /**
     * Default lockout settings
     */
    const _DEFAULT_LOCKOUT_THRESHOLD = 10;
    const _DEFAULT_LOCKOUT_DURATION = 60; // minutes
    const _DEFAULT_LOCKOUT_ATTEMPT_STRATEGY = 'ip';

    /**
     * Default challenge-mode settings
     */
    const _DEFAULT_CHALLENGE_MODE_THRESHOLD = 3;

    /**
     * Default progressive delay settings
     */
    const _DEFAULT_PROGRESSIVE_INCREMENT = 1;
    const _DEFAULT_PROGRESSIVE_MAX = 30;

    /**
     * Default log retention (days)
     */
    const _DEFAULT_LOG_RETENTION_DAYS = 30;

    /**
     * Default fail2ban logging settings
     */
    const _DEFAULT_FAIL2BAN_INCLUDE_LOCKOUTS = true;

    /**
     * Holds the values to be used in the fields callbacks
     */
    private $options;

    /**
     * View instance for rendering
     */
    private $view;

    /**
     * Start up
     */
    public function __construct()
    {
        $this->view = new LDS_Settings_View();
        add_action( 'admin_menu', array( $this, 'add_plugin_page' ) );
        add_action( 'admin_init', array( $this, 'page_init' ) );
    }

    /**
     * Add options page
     */
    public function add_plugin_page()
    {
        // This page will be under "Settings"
        add_options_page(
            'Login Delay Shield Settings',              // page title
            'Login Delay Shield',                       // menu title
            'manage_options',                       // capability
            'login-delay-shield-admin',                 // menu slug
            array( $this, 'create_admin_page' )     // callback function
        );
    }

    /**
     * Options page callback
     */
    public function create_admin_page()
    {
        // Set class property and pass to view
        $this->options = get_option( WLDELAY_OPTION_NAME );
        $this->view->set_options( $this->options );
        $this->view->render();
    }

    /**
     * Register and add settings
     */
    public function page_init()
    {
        register_setting(
            'wldelay_option_group',     // Option group
            WLDELAY_OPTION_NAME,          // Option name
            array( $this, 'sanitize' )  // Sanitize
        );

        add_settings_section(
            'wldelay_setting_section_id', // ID
            'General settings', // Title
            array( $this->view, 'print_section_info' ), // Callback
            'login-delay-shield-admin' // Page
        );

	    add_settings_field(
		    'wldelay_delay_random',                        // id
		    'Check this box to use a random delay',                     // title
		    array( $this->view, 'delay_callback_random' ),       // callback function
		    'login-delay-shield-admin',                 // page
		    'wldelay_setting_section_id'            // section
	    );

        add_settings_field(
            'wldelay_delay',                        // id
            'Set a delay (in seconds)',                     // title
            array( $this->view, 'delay_callback' ),       // callback function
            'login-delay-shield-admin',                 // page
            'wldelay_setting_section_id'            // section
        );

        add_settings_field(
            'wldelay_delay_random_min',
            'Minimum random delay (seconds)',
            array( $this->view, 'delay_callback_random_min' ),
            'login-delay-shield-admin',
            'wldelay_setting_section_id'
        );

        add_settings_field(
            'wldelay_delay_random_max',
            'Maximum random delay (seconds)',
            array( $this->view, 'delay_callback_random_max' ),
            'login-delay-shield-admin',
            'wldelay_setting_section_id'
        );

        add_settings_field(
            'wldelay_progressive_enabled',
            'Enable progressive delay',
            array( $this->view, 'progressive_enabled_callback' ),
            'login-delay-shield-admin',
            'wldelay_setting_section_id'
        );

        add_settings_field(
            'wldelay_progressive_increment',
            'Delay increment per attempt (seconds)',
            array( $this->view, 'progressive_increment_callback' ),
            'login-delay-shield-admin',
            'wldelay_setting_section_id'
        );

        add_settings_field(
            'wldelay_progressive_max',
            'Maximum progressive delay (seconds)',
            array( $this->view, 'progressive_max_callback' ),
            'login-delay-shield-admin',
            'wldelay_setting_section_id'
        );

        // Email notification section
        add_settings_section(
            'wldelay_email_section_id',
            'Email Notifications',
            array( $this->view, 'print_email_section_info' ),
            'login-delay-shield-admin'
        );

        add_settings_field(
            'wldelay_email_enabled',
            'Enable email notifications',
            array( $this->view, 'email_enabled_callback' ),
            'login-delay-shield-admin',
            'wldelay_email_section_id'
        );

        add_settings_field(
            'wldelay_email_threshold',
            'Failed attempts before notification',
            array( $this->view, 'email_threshold_callback' ),
            'login-delay-shield-admin',
            'wldelay_email_section_id'
        );

        add_settings_field(
            'wldelay_email_address',
            'Notification email address',
            array( $this->view, 'email_address_callback' ),
            'login-delay-shield-admin',
            'wldelay_email_section_id'
        );

        add_settings_field(
            'wldelay_email_cooldown',
            'Email cooldown',
            array( $this->view, 'email_cooldown_callback' ),
            'login-delay-shield-admin',
            'wldelay_email_section_id'
        );

        // IP Lockout section
        add_settings_section(
            'wldelay_lockout_section_id',
            'IP Lockout',
            array( $this->view, 'print_lockout_section_info' ),
            'login-delay-shield-admin'
        );

        add_settings_field(
            'wldelay_lockout_enabled',
            'Enable IP lockout',
            array( $this->view, 'lockout_enabled_callback' ),
            'login-delay-shield-admin',
            'wldelay_lockout_section_id'
        );

        add_settings_field(
            'wldelay_lockout_threshold',
            'Failed attempts before lockout',
            array( $this->view, 'lockout_threshold_callback' ),
            'login-delay-shield-admin',
            'wldelay_lockout_section_id'
        );

        add_settings_field(
            'wldelay_lockout_attempt_strategy',
            'Attempt tracking strategy',
            array( $this->view, 'lockout_attempt_strategy_callback' ),
            'login-delay-shield-admin',
            'wldelay_lockout_section_id'
        );

        add_settings_field(
            'wldelay_lockout_duration',
            'Lockout duration (minutes)',
            array( $this->view, 'lockout_duration_callback' ),
            'login-delay-shield-admin',
            'wldelay_lockout_section_id'
        );

        add_settings_field(
            'wldelay_trust_proxy_headers',
            'Trust proxy headers',
            array( $this->view, 'trust_proxy_headers_callback' ),
            'login-delay-shield-admin',
            'wldelay_lockout_section_id'
        );

        // IP Whitelist section
        add_settings_section(
            'wldelay_whitelist_section_id',
            'IP Whitelist',
            array( $this->view, 'print_whitelist_section_info' ),
            'login-delay-shield-admin'
        );

        add_settings_field(
            'wldelay_whitelist_enabled',
            'Enable IP whitelist',
            array( $this->view, 'whitelist_enabled_callback' ),
            'login-delay-shield-admin',
            'wldelay_whitelist_section_id'
        );

        add_settings_field(
            'wldelay_whitelist_ips',
            'Whitelisted IPs',
            array( $this->view, 'whitelist_ips_callback' ),
            'login-delay-shield-admin',
            'wldelay_whitelist_section_id'
        );

        // Country Blocking section
        add_settings_section(
            'wldelay_country_blocking_section_id',
            esc_html__( 'Country Blocking', 'wp-login-delay' ),
            array( $this->view, 'print_country_blocking_section_info' ),
            'login-delay-shield-admin'
        );

        add_settings_field(
            'wldelay_country_blocking_enabled',
            esc_html__( 'Enable country blocking', 'wp-login-delay' ),
            array( $this->view, 'country_blocking_enabled_callback' ),
            'login-delay-shield-admin',
            'wldelay_country_blocking_section_id'
        );

        add_settings_field(
            'wldelay_country_blocking_countries',
            esc_html__( 'Blocked countries', 'wp-login-delay' ),
            array( $this->view, 'country_blocking_countries_callback' ),
            'login-delay-shield-admin',
            'wldelay_country_blocking_section_id'
        );

        // Challenge Mode section
        add_settings_section(
            'wldelay_challenge_mode_section_id',
            esc_html__( 'Challenge Mode', 'wp-login-delay' ),
            array( $this->view, 'print_challenge_mode_section_info' ),
            'login-delay-shield-admin'
        );

        add_settings_field(
            'wldelay_challenge_mode_enabled',
            esc_html__( 'Enable challenge mode', 'wp-login-delay' ),
            array( $this->view, 'challenge_mode_enabled_callback' ),
            'login-delay-shield-admin',
            'wldelay_challenge_mode_section_id'
        );

        add_settings_field(
            'wldelay_challenge_mode_threshold',
            esc_html__( 'Failed attempts before challenge', 'wp-login-delay' ),
            array( $this->view, 'challenge_mode_threshold_callback' ),
            'login-delay-shield-admin',
            'wldelay_challenge_mode_section_id'
        );

        add_settings_field(
            'wldelay_challenge_mode_provider',
            esc_html__( 'Challenge type', 'wp-login-delay' ),
            array( $this->view, 'challenge_mode_provider_callback' ),
            'login-delay-shield-admin',
            'wldelay_challenge_mode_section_id'
        );

        // Log Settings section
        add_settings_section(
            'wldelay_log_section_id',
            'Login Log',
            array( $this->view, 'print_log_section_info' ),
            'login-delay-shield-admin'
        );

        add_settings_field(
            'wldelay_log_retention_days',
            'Log retention (days)',
            array( $this->view, 'log_retention_callback' ),
            'login-delay-shield-admin',
            'wldelay_log_section_id'
        );

        add_settings_field(
            'wldelay_fail2ban_enabled',
            esc_html__( 'Enable fail2ban logging', 'wp-login-delay' ),
            array( $this->view, 'fail2ban_enabled_callback' ),
            'login-delay-shield-admin',
            'wldelay_log_section_id'
        );

        add_settings_field(
            'wldelay_fail2ban_log_path',
            esc_html__( 'Fail2ban log path', 'wp-login-delay' ),
            array( $this->view, 'fail2ban_log_path_callback' ),
            'login-delay-shield-admin',
            'wldelay_log_section_id'
        );

        add_settings_field(
            'wldelay_fail2ban_include_lockouts',
            esc_html__( 'Log lockout events', 'wp-login-delay' ),
            array( $this->view, 'fail2ban_include_lockouts_callback' ),
            'login-delay-shield-admin',
            'wldelay_log_section_id'
        );

        add_settings_field(
            'wldelay_fail2ban_config_download',
            esc_html__( 'fail2ban config', 'wp-login-delay' ),
            array( $this->view, 'fail2ban_config_download_callback' ),
            'login-delay-shield-admin',
            'wldelay_log_section_id'
        );

        // XMLRPC Protection section
        add_settings_section(
            'wldelay_xmlrpc_section_id',
            'XML-RPC Protection',
            array( $this->view, 'print_xmlrpc_section_info' ),
            'login-delay-shield-admin'
        );

        add_settings_field(
            'wldelay_xmlrpc_enabled',
            'Enable XML-RPC protection',
            array( $this->view, 'xmlrpc_enabled_callback' ),
            'login-delay-shield-admin',
            'wldelay_xmlrpc_section_id'
        );

        add_settings_field(
            'wldelay_xmlrpc_block',
            'Block XML-RPC authentication',
            array( $this->view, 'xmlrpc_block_callback' ),
            'login-delay-shield-admin',
            'wldelay_xmlrpc_section_id'
        );

        add_settings_field(
            'wldelay_rest_enabled',
            'Enable REST API protection',
            array( $this->view, 'rest_enabled_callback' ),
            'login-delay-shield-admin',
            'wldelay_xmlrpc_section_id'
        );

        add_settings_field(
            'wldelay_application_password_enabled',
            'Enable application password protection',
            array( $this->view, 'application_password_enabled_callback' ),
            'login-delay-shield-admin',
            'wldelay_xmlrpc_section_id'
        );

        add_settings_field(
            'wldelay_password_reset_enabled',
            esc_html__( 'Enable password reset protection', 'wp-login-delay' ),
            array( $this->view, 'password_reset_enabled_callback' ),
            'login-delay-shield-admin',
            'wldelay_xmlrpc_section_id'
        );

        add_settings_field(
            'wldelay_enumeration_hardening_enabled',
            esc_html__( 'Enable username enumeration hardening', 'wp-login-delay' ),
            array( $this->view, 'enumeration_hardening_enabled_callback' ),
            'login-delay-shield-admin',
            'wldelay_xmlrpc_section_id'
        );

        // Distributed Attack Detection section
        add_settings_section(
            'wldelay_botnet_section_id',
            esc_html__( 'Distributed Attack Detection', 'wp-login-delay' ),
            array( $this->view, 'print_botnet_section_info' ),
            'login-delay-shield-admin'
        );

        add_settings_field(
            'wldelay_botnet_enabled',
            esc_html__( 'Enable distributed attack detection', 'wp-login-delay' ),
            array( $this->view, 'botnet_enabled_callback' ),
            'login-delay-shield-admin',
            'wldelay_botnet_section_id'
        );

        add_settings_field(
            'wldelay_botnet_ip_threshold',
            esc_html__( 'Distinct IPs threshold', 'wp-login-delay' ),
            array( $this->view, 'botnet_ip_threshold_callback' ),
            'login-delay-shield-admin',
            'wldelay_botnet_section_id'
        );

        add_settings_field(
            'wldelay_botnet_window_minutes',
            esc_html__( 'Detection window (minutes)', 'wp-login-delay' ),
            array( $this->view, 'botnet_window_minutes_callback' ),
            'login-delay-shield-admin',
            'wldelay_botnet_section_id'
        );

        // Custom Login URL section
        add_settings_section(
            'wldelay_custom_login_section_id',
            esc_html__( 'Custom Login URL', 'wp-login-delay' ),
            array( $this->view, 'print_custom_login_section_info' ),
            'login-delay-shield-admin'
        );

        add_settings_field(
            'wldelay_custom_login_enabled',
            esc_html__( 'Enable custom login URL', 'wp-login-delay' ),
            array( $this->view, 'custom_login_enabled_callback' ),
            'login-delay-shield-admin',
            'wldelay_custom_login_section_id'
        );

        add_settings_field(
            'wldelay_custom_login_slug',
            esc_html__( 'Custom login slug', 'wp-login-delay' ),
            array( $this->view, 'custom_login_slug_callback' ),
            'login-delay-shield-admin',
            'wldelay_custom_login_section_id'
        );

        // Emergency Recovery URL section
        add_settings_section(
            'wldelay_recovery_section_id',
            __( 'Emergency Recovery URL', 'wp-login-delay' ),
            array( $this->view, 'print_recovery_section_info' ),
            'login-delay-shield-admin'
        );

        add_settings_field(
            'wldelay_recovery_enabled',
            __( 'Enable emergency recovery URL', 'wp-login-delay' ),
            array( $this->view, 'recovery_enabled_callback' ),
            'login-delay-shield-admin',
            'wldelay_recovery_section_id'
        );

    }

    /**
     * Sanitize each setting field as needed
     *
     * @param array $input Contains all settings fields as array keys
     */
    public function sanitize( $input )
    {
        $profile_id = isset( $input['wldelay_protection_profile'] )
            ? wldelay_sanitize_protection_profile_id( $input['wldelay_protection_profile'] )
            : '';

        // Only treat the selected profile as active when the user explicitly applies
        // it. A normal "Save Changes" submit carries the radio value but no apply
        // action, so it must not silently mark a profile as the active one.
        $applying_profile = isset( $input['wldelay_profile_action'] )
            && $input['wldelay_profile_action'] === 'apply'
            && $profile_id !== '';

        if ( $applying_profile ) {
            $profiles = wldelay_get_protection_profiles();
            $input    = array_merge( $input, $profiles[ $profile_id ]['settings'] );
        }

        $new_input = array();
        $new_input['wldelay_protection_profile'] = $applying_profile ? $profile_id : '';

        if( isset( $input['wldelay_delay'] ) ) {
            $delay = absint( $input['wldelay_delay'] );
            $delay = max( 0, min( 10, $delay ) );
            $new_input['wldelay_delay'] = $delay;
        }

        $new_input['wldelay_delay_random'] = ! empty( $input['wldelay_delay_random'] );

        // Random delay min/max (1-10 seconds range)
        $random_min = isset( $input['wldelay_delay_random_min'] ) ? absint( $input['wldelay_delay_random_min'] ) : self::_DEFAULT_RANDOM_MIN;
        $random_max = isset( $input['wldelay_delay_random_max'] ) ? absint( $input['wldelay_delay_random_max'] ) : self::_DEFAULT_RANDOM_MAX;

        $random_min = max( 1, min( 10, $random_min ) );
        $random_max = max( 1, min( 10, $random_max ) );

        // Ensure min <= max
        if( $random_min > $random_max ) {
            $random_min = $random_max;
        }

        $new_input['wldelay_delay_random_min'] = $random_min;
        $new_input['wldelay_delay_random_max'] = $random_max;

        // Email notification settings
        $new_input['wldelay_email_enabled'] = ! empty( $input['wldelay_email_enabled'] );

        $email_threshold = isset( $input['wldelay_email_threshold'] ) ? absint( $input['wldelay_email_threshold'] ) : self::_DEFAULT_EMAIL_THRESHOLD;
        $new_input['wldelay_email_threshold'] = max( 1, min( 100, $email_threshold ) );

        // Sanitize email address (allow empty for fallback to admin email)
        $email_address = isset( $input['wldelay_email_address'] ) ? sanitize_email( $input['wldelay_email_address'] ) : '';
        $new_input['wldelay_email_address'] = $email_address;

        // Email cooldown (0-60 minutes, 0 = disabled)
        $email_cooldown = isset( $input['wldelay_email_cooldown'] )
            ? absint( $input['wldelay_email_cooldown'] )
            : self::_DEFAULT_EMAIL_COOLDOWN;
        $new_input['wldelay_email_cooldown'] = min( 60, $email_cooldown );

        // IP Lockout settings
        $new_input['wldelay_lockout_enabled'] = ! empty( $input['wldelay_lockout_enabled'] );

        $lockout_threshold = isset( $input['wldelay_lockout_threshold'] )
            ? absint( $input['wldelay_lockout_threshold'] )
            : self::_DEFAULT_LOCKOUT_THRESHOLD;
        $new_input['wldelay_lockout_threshold'] = max( 1, min( 100, $lockout_threshold ) );

        $lockout_duration = isset( $input['wldelay_lockout_duration'] )
            ? absint( $input['wldelay_lockout_duration'] )
            : self::_DEFAULT_LOCKOUT_DURATION;
        $new_input['wldelay_lockout_duration'] = max( 1, min( 1440, $lockout_duration ) );

        $lockout_strategy = isset( $input['wldelay_lockout_attempt_strategy'] )
            ? (string) $input['wldelay_lockout_attempt_strategy']
            : self::_DEFAULT_LOCKOUT_ATTEMPT_STRATEGY;
        if ( ! in_array( $lockout_strategy, array( 'ip', 'ip_username' ), true ) ) {
            $lockout_strategy = self::_DEFAULT_LOCKOUT_ATTEMPT_STRATEGY;
        }
        $new_input['wldelay_lockout_attempt_strategy'] = $lockout_strategy;

        // Trust proxy headers (off by default for security)
        $new_input['wldelay_trust_proxy_headers'] = ! empty( $input['wldelay_trust_proxy_headers'] );

        // Challenge mode is disabled by default. This only persists threshold
        // state for a future local challenge provider; no CAPTCHA/UI is enabled here.
        $new_input['wldelay_challenge_mode_enabled'] = ! empty( $input['wldelay_challenge_mode_enabled'] );

        $challenge_threshold = isset( $input['wldelay_challenge_mode_threshold'] )
            ? absint( $input['wldelay_challenge_mode_threshold'] )
            : self::_DEFAULT_CHALLENGE_MODE_THRESHOLD;
        $new_input['wldelay_challenge_mode_threshold'] = max( 1, min( 100, $challenge_threshold ) );

        // Challenge provider: whitelist against the registered provider ids so a
        // tampered value can never select an unregistered provider.
        $challenge_provider = isset( $input['wldelay_challenge_mode_provider'] )
            ? sanitize_key( $input['wldelay_challenge_mode_provider'] )
            : 'math';
        if ( ! in_array( $challenge_provider, array_keys( wldelay_get_challenge_providers() ), true ) ) {
            $challenge_provider = 'math';
        }
        $new_input['wldelay_challenge_mode_provider'] = $challenge_provider;

        // Progressive delay settings
        $new_input['wldelay_progressive_enabled'] = ! empty( $input['wldelay_progressive_enabled'] );

        $progressive_increment = isset( $input['wldelay_progressive_increment'] )
            ? absint( $input['wldelay_progressive_increment'] )
            : self::_DEFAULT_PROGRESSIVE_INCREMENT;
        $new_input['wldelay_progressive_increment'] = max( 1, min( 10, $progressive_increment ) );

        $progressive_max = isset( $input['wldelay_progressive_max'] )
            ? absint( $input['wldelay_progressive_max'] )
            : self::_DEFAULT_PROGRESSIVE_MAX;
        $new_input['wldelay_progressive_max'] = max( 5, min( 60, $progressive_max ) );

        // IP Whitelist settings
        $new_input['wldelay_whitelist_enabled'] = ! empty( $input['wldelay_whitelist_enabled'] );

        $whitelist_ips = isset( $input['wldelay_whitelist_ips'] ) ? $input['wldelay_whitelist_ips'] : '';
        $new_input['wldelay_whitelist_ips'] = $this->sanitize_whitelist_ips( $whitelist_ips );

        // Country Blocking settings
        $new_input['wldelay_country_blocking_enabled'] = ! empty( $input['wldelay_country_blocking_enabled'] );

        $blocked_countries = isset( $input['wldelay_country_blocking_countries'] )
            ? $input['wldelay_country_blocking_countries']
            : '';
        $new_input['wldelay_country_blocking_countries'] = $this->sanitize_country_codes( $blocked_countries );

        // Log retention settings (1-365 days, 0 = keep forever)
        $log_retention = isset( $input['wldelay_log_retention_days'] )
            ? absint( $input['wldelay_log_retention_days'] )
            : self::_DEFAULT_LOG_RETENTION_DAYS;
        $new_input['wldelay_log_retention_days'] = min( 365, $log_retention );

        // fail2ban-compatible file logging is disabled by default.
        $new_input['wldelay_fail2ban_enabled'] = ! empty( $input['wldelay_fail2ban_enabled'] );
        $raw_fail2ban_log_path = isset( $input['wldelay_fail2ban_log_path'] ) ? (string) $input['wldelay_fail2ban_log_path'] : '';
        $new_input['wldelay_fail2ban_log_path'] = $raw_fail2ban_log_path !== ''
            ? wldelay_sanitize_fail2ban_log_path( $raw_fail2ban_log_path )
            : '';
        if ( $raw_fail2ban_log_path !== '' && $new_input['wldelay_fail2ban_log_path'] === '' ) {
            $new_input['wldelay_fail2ban_enabled'] = false;
            if ( function_exists( 'add_settings_error' ) ) {
                add_settings_error(
                    WLDELAY_OPTION_NAME,
                    'wldelay_fail2ban_log_path_invalid',
                    esc_html__( 'fail2ban logging was disabled because the selected log path is not allowed. Use a .log file in the protected default directory, or leave the path empty for the protected default log location.', 'wp-login-delay' ),
                    'error'
                );
            }
        }
        $new_input['wldelay_fail2ban_include_lockouts'] = ! empty( $input['wldelay_fail2ban_include_lockouts'] );

        // XMLRPC Protection settings
        $new_input['wldelay_xmlrpc_enabled'] = ! empty( $input['wldelay_xmlrpc_enabled'] );
        $new_input['wldelay_xmlrpc_block'] = ! empty( $input['wldelay_xmlrpc_block'] );
        $new_input['wldelay_rest_enabled'] = ! empty( $input['wldelay_rest_enabled'] );
        $new_input['wldelay_application_password_enabled'] = ! empty( $input['wldelay_application_password_enabled'] );
        $new_input['wldelay_password_reset_enabled'] = ! empty( $input['wldelay_password_reset_enabled'] );

        // Username-enumeration hardening (default off; opt-in because it
        // changes login/password-reset UX site-wide).
        $new_input['wldelay_enumeration_hardening_enabled'] = ! empty( $input['wldelay_enumeration_hardening_enabled'] );

        // Botnet / distributed-attack detection settings (F-1-9).
        $new_input['wldelay_botnet_enabled'] = ! empty( $input['wldelay_botnet_enabled'] );

        $botnet_threshold = isset( $input['wldelay_botnet_ip_threshold'] )
            ? absint( $input['wldelay_botnet_ip_threshold'] )
            : 5;
        $new_input['wldelay_botnet_ip_threshold'] = max( 2, min( 100, $botnet_threshold ) );

        $botnet_window = isset( $input['wldelay_botnet_window_minutes'] )
            ? absint( $input['wldelay_botnet_window_minutes'] )
            : 15;
        $new_input['wldelay_botnet_window_minutes'] = max( 5, min( 60, $botnet_window ) );

        // Custom Login URL settings
        $new_input['wldelay_custom_login_enabled'] = ! empty( $input['wldelay_custom_login_enabled'] );
        $raw_slug = isset( $input['wldelay_custom_login_slug'] ) ? (string) $input['wldelay_custom_login_slug'] : '';
        $new_input['wldelay_custom_login_slug'] = $this->sanitize_login_slug( $raw_slug );

        // Emergency Recovery URL enable flag (checkbox).
        $new_input['wldelay_recovery_enabled'] = ! empty( $input['wldelay_recovery_enabled'] );

        // token_hash / generated_at / last_used_at are written ONLY by the
        // recovery handlers, never by this form. Carry the stored values through
        // so a settings save never wipes an active recovery token while enabled.
        // When disabled, clear managed token fields so re-enabling cannot revive
        // an old secret URL.
        // When the recovery handler calls update_option() directly (not a form
        // submit), $input already contains the correct managed values — prefer
        // those over the pre-update DB state so the sanitize callback never
        // drops a freshly generated token hash.
        $existing = get_option( 'wldelay_options', array() );
        $existing = is_array( $existing ) ? $existing : array();
        foreach ( array( 'wldelay_recovery_token_hash', 'wldelay_recovery_generated_at', 'wldelay_recovery_last_used_at' ) as $managed_key ) {
            if ( isset( $input[ $managed_key ] ) ) {
                // The recovery handler is writing a new value — honour it.
                $new_input[ $managed_key ] = $input[ $managed_key ];
            } elseif ( ! $new_input['wldelay_recovery_enabled'] ) {
                $new_input[ $managed_key ] = '';
            } elseif ( isset( $existing[ $managed_key ] ) ) {
                // Normal settings-form save — carry the stored value through.
                $new_input[ $managed_key ] = $existing[ $managed_key ];
            }
        }

        // Coherence check: surface advisory warnings for contradictory-but-valid
        // combinations. Warnings never block the save — $new_input is returned
        // unchanged.
        if ( function_exists( 'add_settings_error' ) ) {
            foreach ( wldelay_settings_coherence_warnings( $new_input ) as $i => $warning ) {
                add_settings_error( WLDELAY_OPTION_NAME, 'wldelay_coherence_' . $i, $warning, 'warning' );
            }
        }

        return $new_input;
    }

    /**
     * Sanitize a custom login slug.
     *
     * Produces a lowercase alphanumeric + hyphen slug. Rejects reserved slugs.
     *
     * @param string $slug Raw slug input.
     * @return string Sanitized slug, or 'my-login' if empty/invalid/reserved.
     */
    public function sanitize_login_slug( $slug ) {
        // Lowercase and strip anything that isn't a-z, 0-9, or hyphen.
        $slug = strtolower( (string) $slug );
        $slug = preg_replace( '/[^a-z0-9-]/', '', $slug );
        $slug = trim( $slug, '-' );

        if ( empty( $slug ) ) {
            return 'my-login';
        }

        // Block slugs that would conflict with WordPress core paths.
        // Note: entries are compared AFTER sanitization (lowercase, a-z0-9- only),
        // so entries like 'wp-login.php' are excluded — they cannot match.
        $reserved = array(
            'wp-admin',
            'wp-login',
            'admin',
            'login',
            'wp-cron',
            'wp-json',
            'wp-content',
            'wp-includes',
            'wp-signup',
            'wp-activate',
            'xmlrpc',
            'feed',
            'robots',
            'sitemap',
        );

        if ( in_array( $slug, $reserved, true ) ) {
            return 'my-login';
        }

        return $slug;
    }

    /**
     * Sanitize whitelist IPs
     * Validates each IP/CIDR and removes invalid entries
     *
     * @param string $input Raw textarea input
     * @return string Sanitized IPs, one per line
     */
    public function sanitize_whitelist_ips( $input )
    {
        if ( empty( $input ) ) {
            return '';
        }

        $lines = explode( "\n", $input );
        $valid_ips = array();

        foreach ( $lines as $line ) {
            $line = trim( $line );
            if ( empty( $line ) ) {
                continue;
            }

            // Check for CIDR notation
            if ( strpos( $line, '/' ) !== false ) {
                list( $ip, $mask ) = explode( '/', $line, 2 );
                $ip = trim( $ip );
                $mask = (int) trim( $mask );

                // Validate IPv4 CIDR
                if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) && $mask >= 0 && $mask <= 32 ) {
                    $valid_ips[] = $ip . '/' . $mask;
                }
                // Validate IPv6 CIDR
                elseif ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) && $mask >= 0 && $mask <= 128 ) {
                    $valid_ips[] = $ip . '/' . $mask;
                }
            } else {
                // Plain IP address
                if ( filter_var( $line, FILTER_VALIDATE_IP ) ) {
                    $valid_ips[] = $line;
                }
            }
        }

        return implode( "\n", $valid_ips );
    }

    /**
     * Sanitize country codes.
     *
     * Accepts two-letter ISO 3166-1 alpha-2 shaped codes separated by commas or
     * whitespace. The plugin deliberately does not bundle a country-code
     * database, so this validates shape only.
     *
     * @param string $input Raw country-code list.
     * @return string Uppercase country codes, one per line.
     */
    public function sanitize_country_codes( $input ) {
        return wldelay_sanitize_country_codes( $input );
    }

}

/**
 * Normalize a single country code.
 *
 * @param string $country_code Raw country code.
 * @return string Uppercase two-letter code, or empty string when invalid.
 */
function wldelay_normalize_country_code( $country_code ) {
    $country_code = strtoupper( trim( (string) $country_code ) );

    return preg_match( '/^[A-Z]{2}$/', $country_code ) ? $country_code : '';
}

/**
 * Sanitize a country-code list.
 *
 * @param string|array $input Raw country-code list.
 * @return string Uppercase country codes, one per line.
 */
function wldelay_sanitize_country_codes( $input ) {
    if ( is_array( $input ) ) {
        $input = implode( "\n", $input );
    }

    $tokens = preg_split( '/[\s,;]+/', (string) $input );
    if ( ! is_array( $tokens ) ) {
        return '';
    }

    $codes = array();
    foreach ( $tokens as $token ) {
        $code = wldelay_normalize_country_code( $token );
        if ( '' !== $code ) {
            $codes[ $code ] = true;
        }
    }

    return implode( "\n", array_keys( $codes ) );
}

/**
 * Detect contradictory-but-valid settings combinations (F-1-3).
 *
 * Every rule is advisory: the save always succeeds; warnings surface via
 * add_settings_error( ..., 'warning' ). Rules read like a table — one guard,
 * one message — so each is independently unit-testable.
 *
 * @param array $options Sanitized options about to be persisted.
 * @return string[] Translated warning messages (empty when coherent).
 */
function wldelay_settings_coherence_warnings( array $options ) {
    $warnings = array();

    // Rule 1: fail2ban enabled but log directory is not writable (or path unresolvable).
    if ( ! empty( $options['wldelay_fail2ban_enabled'] ) ) {
        $path = isset( $options['wldelay_fail2ban_log_path'] )
            ? wldelay_fail2ban_resolve_log_path( $options['wldelay_fail2ban_log_path'] )
            : wldelay_fail2ban_resolve_log_path();
        $dir  = dirname( $path );
        if ( '' === $path || ( is_dir( $dir ) && ! wp_is_writable( $dir ) ) ) {
            $warnings[] = __( 'fail2ban logging is enabled but the log directory is not writable — no lines will be written.', 'wp-login-delay' );
        }
    }

    // Rule 2: whitelist enabled but no IP entries defined.
    if ( ! empty( $options['wldelay_whitelist_enabled'] ) ) {
        $ips = isset( $options['wldelay_whitelist_ips'] ) ? trim( (string) $options['wldelay_whitelist_ips'] ) : '';
        if ( '' === $ips ) {
            $warnings[] = __( 'The IP whitelist is enabled but empty — it currently bypasses nothing.', 'wp-login-delay' );
        }
    }

    if ( ! empty( $options['wldelay_country_blocking_enabled'] ) ) {
        $countries = isset( $options['wldelay_country_blocking_countries'] ) ? trim( (string) $options['wldelay_country_blocking_countries'] ) : '';
        if ( '' === $countries ) {
            $warnings[] = __( 'Country blocking is enabled but no country codes are configured — it currently blocks nothing.', 'wp-login-delay' );
        }
    }

    // Rule 3: progressive delay maximum is below the base delay.
    if ( ! empty( $options['wldelay_progressive_enabled'] ) ) {
        $base = isset( $options['wldelay_delay'] ) ? (int) $options['wldelay_delay'] : 0;
        $max  = isset( $options['wldelay_progressive_max'] ) ? (int) $options['wldelay_progressive_max'] : 0;
        if ( $max > 0 && $max < $base ) {
            $warnings[] = __( 'The progressive delay maximum is below the base delay — progression can never increase the delay.', 'wp-login-delay' );
        }
    }

    // Rule 4: email alert threshold is above the lockout threshold (alert may never fire).
    if ( ! empty( $options['wldelay_email_enabled'] ) && ! empty( $options['wldelay_lockout_enabled'] ) ) {
        $email_t   = isset( $options['wldelay_email_threshold'] ) ? (int) $options['wldelay_email_threshold'] : 0;
        $lockout_t = isset( $options['wldelay_lockout_threshold'] ) ? (int) $options['wldelay_lockout_threshold'] : 0;
        if ( $email_t > $lockout_t && $lockout_t > 0 ) {
            $warnings[] = __( 'The email alert threshold is above the lockout threshold — the counter freezes during a lockout, so the alert may never be sent.', 'wp-login-delay' );
        }
    }

    // Rule 5: distributed-attack detection on but email alerts are off.
    if ( ! empty( $options['wldelay_botnet_enabled'] ) && empty( $options['wldelay_email_enabled'] ) ) {
        $warnings[] = __( 'Distributed-attack detection is on but email alerts are off — detections will appear on the dashboard only.', 'wp-login-delay' );
    }

    return $warnings;
}
