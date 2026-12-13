<?php
/**
 * Plugin Name:       IP Access Control
 * Description:       Control de acceso geográfico por país (Lista Blanca / Lista Negra) con protección anti-spoofing, verificación de buscadores, exclusión de IPs/URLs y registro de bloqueos.
 * Version:           2.3.0
 * Author:            GIULIARI'S DESIGN
 * Author URI:        https://giuliaridesign.net
 * License:           GPLv2 o posterior
 * License URI:       http://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       geo-access-control
 * Domain Path:       /languages
 */

// Evita el acceso directo al archivo
if (!defined('ABSPATH')) {
    exit;
}

// =========================================================
// MÓDULO PRINCIPAL DEL PLUGIN
// =========================================================

define('GAC_VERSION', '2.3.0');
define('GAC_DB_VERSION', '2.3.0');
define('GAC_PLUGIN_NAME', 'IP Access Control');
define('GAC_PLUGIN_AUTHOR', "GIULIARI'S DESIGN");
define('GAC_PLUGIN_AUTHOR_URI', 'https://giuliaridesign.net');
define('GAC_PLUGIN_DIR', plugin_dir_path(__FILE__));
define('GAC_PLUGIN_URL', plugin_dir_url(__FILE__));

// Carga las dependencias y archivos
require_once GAC_PLUGIN_DIR . 'includes/countries.php';
require_once GAC_PLUGIN_DIR . 'includes/geo-helpers.php';
require_once GAC_PLUGIN_DIR . 'admin/admin-settings.php';

/**
 * Carga el text domain del plugin para traducciones.
 *
 * @return void
 */
function gac_load_textdomain() {
    load_plugin_textdomain('geo-access-control', false, dirname(plugin_basename(__FILE__)) . '/languages');
}
add_action('plugins_loaded', 'gac_load_textdomain');

/**
 * Función principal para verificar el acceso geográfico.
 *
 * @return void
 */
function gac_check_geo_access() {
    $options = gac_get_settings();

    // Omitir comprobación en peticiones administrativas, sistema, IPs/URLs excluidas o bots permitidos
    if (gac_should_skip_check($options)) {
        return;
    }

    $user_ip = gac_get_user_ip($options);
    if (empty($user_ip)) {
        return;
    }

    $mode = $options['mode'];
    $countries = is_array($options['countries']) ? $options['countries'] : [];

    // Obtener el país del usuario (Cloudflare -> Transient -> APIs HTTPS/HTTP)
    $user_country_code = gac_get_country_code($user_ip, $options);

    // Si no se pudo obtener el país, no bloquear para evitar falsos positivos
    if (empty($user_country_code)) {
        return;
    }

    $is_blocked = false;

    if ($mode === 'whitelist' && !in_array($user_country_code, $countries, true)) {
        $is_blocked = true;
    } elseif ($mode === 'blacklist' && in_array($user_country_code, $countries, true)) {
        $is_blocked = true;
    }

    if ($is_blocked) {
        global $wpdb;
        $table_name = $wpdb->prefix . 'geo_access_logs';
        $request_uri = isset($_SERVER['REQUEST_URI']) ? substr(sanitize_text_field(wp_unslash($_SERVER['REQUEST_URI'])), 0, 255) : '';
        $user_agent = isset($_SERVER['HTTP_USER_AGENT']) ? substr(sanitize_text_field(wp_unslash($_SERVER['HTTP_USER_AGENT'])), 0, 255) : '';

        $wpdb->insert(
            $table_name,
            [
                'ip'          => $user_ip,
                'country'     => $user_country_code,
                'request_uri' => $request_uri,
                'user_agent'  => $user_agent,
                'timestamp'   => current_time('mysql'),
            ],
            [
                '%s',
                '%s',
                '%s',
                '%s',
                '%s',
            ]
        );

        // Mostrar página de bloqueo con opciones personalizadas
        $block_message = !empty($options['block_message']) ? $options['block_message'] : __('403: Acceso Denegado', 'geo-access-control');
        $block_color = !empty($options['block_color']) ? $options['block_color'] : '#f87171';

        status_header(403);
        nocache_headers();
        echo '<!DOCTYPE html><html lang="es"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><meta name="robots" content="noindex, nofollow"><title>' . esc_html__('Acceso Denegado', 'geo-access-control') . '</title><style>body { background-color: ' . esc_attr($block_color) . '; color: #ffffff; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Oxygen-Sans, Ubuntu, Cantarell, "Helvetica Neue", sans-serif; text-align: center; padding: 24px; box-sizing: border-box; } .gac-blocked-box { background: rgba(0, 0, 0, 0.18); backdrop-filter: blur(6px); padding: 36px 42px; border-radius: 12px; max-width: 560px; box-shadow: 0 12px 30px rgba(0, 0, 0, 0.16); } h1 { font-size: 1.9rem; margin: 0; line-height: 1.35; }</style></head><body><div class="gac-blocked-box"><h1>' . esc_html($block_message) . '</h1></div></body></html>';
        exit;
    }
}
add_action('template_redirect', 'gac_check_geo_access');

/**
 * Registra los scripts y estilos del panel de administración exclusivamente en su página.
 *
 * @param string $hook
 * @return void
 */
function gac_admin_scripts($hook) {
    if ($hook !== 'settings_page_geo-access-control') {
        return;
    }

    wp_enqueue_style('wp-color-picker');
    wp_enqueue_style('dashicons');
    wp_enqueue_style('gac-style', GAC_PLUGIN_URL . 'assets/css/style.css', ['dashicons'], GAC_VERSION);
    wp_enqueue_script('gac-script', GAC_PLUGIN_URL . 'assets/js/script.js', ['jquery', 'wp-color-picker'], GAC_VERSION, true);
}
add_action('admin_enqueue_scripts', 'gac_admin_scripts');

/**
 * Tarea programada diaria para limpiar logs antiguos y optimizar la base de datos.
 *
 * @return void
 */
function gac_cleanup_old_logs() {
    global $wpdb;
    $table_name = $wpdb->prefix . 'geo_access_logs';
    $options = gac_get_settings();
    $days = !empty($options['log_retention_days']) ? max(1, intval($options['log_retention_days'])) : 30;
    $cutoff = gmdate('Y-m-d H:i:s', strtotime("-{$days} days", current_time('timestamp')));

    // 1. Eliminar registros anteriores a X días
    $wpdb->query(
        $wpdb->prepare("DELETE FROM {$table_name} WHERE timestamp < %s", $cutoff)
    );

    // 2. Control de tamaño: evitar que la tabla supere 5.000 registros en caso de ataques masivos
    $total = (int) $wpdb->get_var("SELECT COUNT(*) FROM {$table_name}");
    if ($total > 5000) {
        $to_delete = $total - 5000;
        $wpdb->query(
            $wpdb->prepare("DELETE FROM {$table_name} ORDER BY id ASC LIMIT %d", $to_delete)
        );
    }
}
add_action('gac_daily_cleanup_logs', 'gac_cleanup_old_logs');

/**
 * Crea o actualiza la tabla de logs y programa el cron.
 *
 * @return void
 */
function gac_install() {
    global $wpdb;
    $table_name = $wpdb->prefix . 'geo_access_logs';
    $charset_collate = $wpdb->get_charset_collate();

    $sql = "CREATE TABLE {$table_name} (
        id bigint(20) NOT NULL AUTO_INCREMENT,
        ip varchar(100) NOT NULL,
        country varchar(2) NOT NULL,
        request_uri varchar(255) DEFAULT '' NOT NULL,
        user_agent varchar(255) DEFAULT '' NOT NULL,
        timestamp datetime DEFAULT CURRENT_TIMESTAMP NOT NULL,
        PRIMARY KEY (id),
        KEY idx_timestamp (timestamp),
        KEY idx_ip (ip),
        KEY idx_country (country)
    ) {$charset_collate};";

    require_once ABSPATH . 'wp-admin/includes/upgrade.php';
    dbDelta($sql);

    update_option('gac_db_version', GAC_DB_VERSION, false);

    // Programar limpieza diaria si no está activa
    if (!wp_next_scheduled('gac_daily_cleanup_logs')) {
        wp_schedule_event(time(), 'daily', 'gac_daily_cleanup_logs');
    }
}
register_activation_hook(__FILE__, 'gac_install');

/**
 * Actualiza el esquema de base de datos automáticamente si se actualizó el plugin sin reactivar.
 *
 * @return void
 */
function gac_maybe_upgrade_db() {
    if (get_option('gac_db_version') !== GAC_DB_VERSION) {
        gac_install();
    }
}
add_action('admin_init', 'gac_maybe_upgrade_db');

/**
 * Limpia eventos programados al desactivar el plugin.
 *
 * @return void
 */
function gac_deactivate() {
    $timestamp = wp_next_scheduled('gac_daily_cleanup_logs');
    if ($timestamp) {
        wp_unschedule_event($timestamp, 'gac_daily_cleanup_logs');
    }
}
register_deactivation_hook(__FILE__, 'gac_deactivate');
