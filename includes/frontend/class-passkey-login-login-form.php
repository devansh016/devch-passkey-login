<?php
/**
 * Login form integration.
 *
 * @package devch-passkey-login
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Passkey_Login_Login_Form {
	/**
	 * Setup hooks.
	 *
	 * @return void
	 */
	public function init(): void {
		add_action( 'login_form', array( $this, 'render_login_button' ) );
		add_action( 'login_enqueue_scripts', array( $this, 'enqueue_assets' ) );
	}

	/**
	 * Render passkey login button.
	 *
	 * @return void
	 */
	public function render_login_button(): void {
		if ( ! Passkey_Login_Settings::passkeys_enabled() || '1' !== (string) Passkey_Login_Settings::get( 'show_login_button' ) ) {
			return;
		}

		echo '<div class="devch-passkey-login-login-wrap">';
		echo '<div class="devch-passkey-login-divider" aria-hidden="true"><span>' . esc_html__( 'or', 'devch-passkey-login' ) . '</span></div>';
		echo '<p class="devch-passkey-login-button-wrap">';
		echo '<button type="button" id="devch-passkey-login-login" class="button button-secondary button-large">';
		echo '<span class="devch-passkey-login-label">' . esc_html__( 'Sign in with a passkey', 'devch-passkey-login' ) . '</span>';
		echo '</button>';
		echo '</p>';
		echo '</div>';
		echo '<input type="hidden" name="devch_passkey_login_passkey_assertion" id="devch-passkey-login-assertion" value="" />';
		echo '<input type="hidden" name="devch_passkey_login_passkey_nonce" value="' . esc_attr( wp_create_nonce( 'devch_passkey_login_passkey_login' ) ) . '" />';
		echo '<p id="devch-passkey-login-status" class="message" style="display:none;"></p>';
	}

	/**
	 * Enqueue login assets.
	 *
	 * @return void
	 */
	public function enqueue_assets(): void {
		if ( ! Passkey_Login_Settings::passkeys_enabled() || '1' !== (string) Passkey_Login_Settings::get( 'show_login_button' ) ) {
			return;
		}

		wp_enqueue_style(
			'devch-passkey-login-login',
			PASSKEY_LOGIN_PLUGIN_URL . 'assets/src/css/login.css',
			array(),
			PASSKEY_LOGIN_VERSION
		);

		wp_enqueue_script(
			'devch-passkey-login-authenticate',
			PASSKEY_LOGIN_PLUGIN_URL . 'assets/src/js/passkey-authenticate.js',
			array(),
			PASSKEY_LOGIN_VERSION,
			true
		);

		wp_localize_script(
			'devch-passkey-login-authenticate',
			'passkeyLoginAuth',
			array(
				'restUrl' => esc_url_raw( rest_url( 'devch-passkey-login/v1' ) ),
				'nonce'   => wp_create_nonce( 'wp_rest' ),
				'i18n'    => array(
					'notSupported' => __( 'Passkeys are not supported on this browser.', 'devch-passkey-login' ),
					'failed'       => __( 'Passkey authentication failed.', 'devch-passkey-login' ),
				),
			)
		);
	}
}
