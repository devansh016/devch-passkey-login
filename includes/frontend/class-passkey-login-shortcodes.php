<?php
/**
 * Frontend shortcodes.
 *
 * @package devch-passkey-login
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Passkey_Login_Shortcodes {
	/**
	 * Initialize hooks.
	 *
	 * @return void
	 */
	public function init(): void {
		add_shortcode( 'devch_passkey_login_passkey_register', array( $this, 'register_shortcode' ) );
	}

	/**
	 * Render registration button shortcode.
	 *
	 * @return string
	 */
	public function register_shortcode(): string {
		if ( ! is_user_logged_in() ) {
			return '';
		}

		if ( ! Passkey_Login_Settings::passkeys_enabled() || '1' !== (string) Passkey_Login_Settings::get( 'allow_profile_registration' ) ) {
			return '';
		}

		wp_enqueue_script(
			'devch-passkey-login-register',
			PASSKEY_LOGIN_PLUGIN_URL . 'assets/src/js/passkey-register.js',
			array(),
			PASSKEY_LOGIN_VERSION,
			true
		);

		wp_localize_script(
			'devch-passkey-login-register',
			'passkeyLoginRegister',
			array(
				'restUrl' => esc_url_raw( rest_url( 'devch-passkey-login/v1' ) ),
				'nonce'   => wp_create_nonce( 'wp_rest' ),
				'i18n'    => array(
					'notSupported' => __( 'Passkeys are not supported on this browser.', 'devch-passkey-login' ),
					'failed'       => __( 'Passkey registration failed.', 'devch-passkey-login' ),
					'success'      => __( 'Passkey added successfully.', 'devch-passkey-login' ),
					'namePrompt'   => __( 'Enter a name for this passkey:', 'devch-passkey-login' ),
					'nameDefault'  => __( 'My Passkey', 'devch-passkey-login' ),
				),
			)
		);

		return '<button type="button" id="devch-passkey-login-register" class="button button-secondary">' . esc_html__( 'Add Passkey', 'devch-passkey-login' ) . '</button><p id="devch-passkey-login-register-status" style="display:none;"></p>';
	}
}
