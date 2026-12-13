<?php
/**
 * Rutina de desinstalación de IP Access Control.
 * Se ejecuta automáticamente cuando el administrador elimina el plugin desde
 * el panel de WordPress (Plugins -> Borrar), tras desactivarlo.
 */

if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

/**
 * Elimina tabla, opciones, transients y cron del sitio actual.
 *
 * @return void
 */
function gac_uninstall_current_site() {
    global $wpdb;

    // 1. Eliminar la tabla personalizada de registros
    $table_name = $wpdb->prefix . 'geo_access_logs';
    $wpdb->query("DROP TABLE IF EXISTS `{$table_name}`");

    // 2. Eliminar opciones del plugin
    delete_option('gac_settings');
    delete_option('gac_last_check_debug');
    delete_option('gac_db_version');

    // 3. Limpiar transients generados por el plugin (caché geográfica y verificación de bots)
    $like_transients = [
        $wpdb->esc_like('_transient_gac_geo_') . '%',
        $wpdb->esc_like('_transient_timeout_gac_geo_') . '%',
        $wpdb->esc_like('_transient_gac_bot_dns_') . '%',
        $wpdb->esc_like('_transient_timeout_gac_bot_dns_') . '%',
    ];

    foreach ($like_transients as $pattern) {
        $wpdb->query(
            $wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $pattern)
        );
    }

    // 4. Desprogramar cualquier evento cron pendiente
    if (function_exists('wp_clear_scheduled_hook')) {
        wp_clear_scheduled_hook('gac_daily_cleanup_logs');
    }
}

if (is_multisite()) {
    $site_ids = get_sites([
        'fields' => 'ids',
        'number' => 0,
    ]);

    foreach ($site_ids as $site_id) {
        switch_to_blog((int) $site_id);
        gac_uninstall_current_site();
        restore_current_blog();
    }

    // Limpiar posibles opciones a nivel de red
    delete_site_option('gac_settings');
    delete_site_option('gac_db_version');
} else {
    gac_uninstall_current_site();
}

if (function_exists('wp_cache_flush')) {
    wp_cache_flush();
}
