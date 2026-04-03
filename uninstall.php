<?php
/**
 * Uninstall cleanup for Devch Passkey Login.
 *
 * @package devch-passkey-login
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

global $wpdb;

/**
 * Drop plugin tables for the current blog.
 *
 * @return void
 */
function devch_passkey_login_drop_site_tables(): void {
	global $wpdb;

	$devch_passkey_login_tables = array(
		$wpdb->prefix . 'devch_passkey_login_credentials',
		$wpdb->prefix . 'devch_passkey_login_challenges',
	);

	foreach ( $devch_passkey_login_tables as $devch_passkey_login_table ) {
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange -- Uninstall must drop plugin-owned tables.
		$wpdb->query(
			$wpdb->prepare(
				'DROP TABLE IF EXISTS %i',
				$devch_passkey_login_table
			)
		);
		// phpcs:enable
	}
}

if ( is_multisite() ) {
	$devch_passkey_login_site_ids = get_sites(
		array(
			'fields' => 'ids',
		)
	);

	foreach ( $devch_passkey_login_site_ids as $devch_passkey_login_site_id ) {
		switch_to_blog( (int) $devch_passkey_login_site_id );
		delete_option( 'devch_passkey_login_settings' );
		devch_passkey_login_drop_site_tables();
		restore_current_blog();
	}

	delete_site_option( 'devch_passkey_login_network_settings' );

	$devch_passkey_login_main_prefix  = $wpdb->get_blog_prefix( get_main_site_id() );
	$devch_passkey_login_audit_tables = array(
		$devch_passkey_login_main_prefix . 'devch_passkey_login_network_audit_log',
	);

	foreach ( $devch_passkey_login_audit_tables as $devch_passkey_login_audit_table ) {
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.DirectDatabaseQuery.SchemaChange -- Uninstall must drop plugin-owned tables.
		$wpdb->query(
			$wpdb->prepare(
				'DROP TABLE IF EXISTS %i',
				$devch_passkey_login_audit_table
			)
		);
		// phpcs:enable
	}
} else {
	delete_option( 'devch_passkey_login_settings' );
	devch_passkey_login_drop_site_tables();
}
