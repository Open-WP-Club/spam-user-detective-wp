<?php
/**
 * Runs when the plugin is deleted from the Plugins screen: removes its
 * settings and data, unless "Keep data when the plugin is deleted" is ticked
 * in its settings. On multisite every site is cleaned up.
 *
 * This removes the domain whitelist and blacklist, and the registration IP and time saved for each user.
 * No users are deleted.
 *
 * @package Spam_User_Detective
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

/**
 * Remove the plugin's data from the current site.
 */
function spam_detective_uninstall_site() {
	global $wpdb;

	if ( 'yes' === get_option( 'spam_detective_keep_data' ) ) {
		return;
	}

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
	$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( 'spam_detective_' ) . '%' ) );
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
	$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( '_transient_spam_detective_' ) . '%', $wpdb->esc_like( '_transient_timeout_spam_detective_' ) . '%' ) );
	wp_clear_scheduled_hook( 'spam_detective_cleanup_cache' );
	delete_metadata( 'user', 0, 'spam_detective_registration_ip', '', true );
	delete_metadata( 'user', 0, 'spam_detective_registration_time', '', true );

	delete_option( 'spam_detective_keep_data' );
}

if ( is_multisite() ) {
	foreach ( get_sites(
		array(
			'fields' => 'ids',
			'number' => 0,
		)
	) as $spam_detective_site_id ) {
		switch_to_blog( $spam_detective_site_id );
		spam_detective_uninstall_site();
		restore_current_blog();
	}
} else {
	spam_detective_uninstall_site();
}
