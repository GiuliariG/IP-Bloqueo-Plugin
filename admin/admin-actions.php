<?php
// Evita el acceso directo al archivo
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Escapa valores para evitar CSV Formula Injection (=, +, -, @, tab, CR).
 *
 * @param string $value
 * @return string
 */
function gac_csv_safe_cell($value) {
    $value = (string) $value;
    if ($value !== '' && preg_match('/^[=+\-@\t\r]/', $value)) {
        return "'" . $value;
    }
    return $value;
}

/**
 * Sanitiza la lista multilínea de IPs o rangos CIDR.
 *
 * @param string $raw
 * @return string
 */
function gac_sanitize_ip_list($raw) {
    $lines = preg_split('/\r\n|\r|\n/', (string) $raw);
    $clean = [];

    foreach ($lines as $line) {
        $line = trim(sanitize_text_field($line));
        if ($line === '') {
            continue;
        }
        $clean[] = $line;
    }

    return implode("\n", array_unique($clean));
}

/**
 * Sanitiza la lista multilínea de URLs/rutas excluidas.
 *
 * @param string $raw
 * @return string
 */
function gac_sanitize_url_list($raw) {
    $lines = preg_split('/\r\n|\r|\n/', (string) $raw);
    $clean = [];

    foreach ($lines as $line) {
        $line = trim(sanitize_text_field($line));
        if ($line === '') {
            continue;
        }
        if ($line[0] !== '/') {
            $line = '/' . $line;
        }
        $clean[] = $line;
    }

    return implode("\n", array_unique($clean));
}

/**
 * Procesa las acciones POST del panel de administración antes de enviar cabeceras HTTP.
 *
 * @return void
 */
function gac_handle_admin_actions() {
    if (!is_admin() || !isset($_GET['page']) || $_GET['page'] !== 'geo-access-control') {
        return;
    }

    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        return;
    }

    if (!current_user_can('manage_options')) {
        wp_die(esc_html__('No tienes permisos suficientes para realizar esta acción.', 'geo-access-control'), 403);
    }

    $redirect_url = admin_url('options-general.php?page=geo-access-control');

    // 1. Exportar logs a CSV (antes de cualquier salida HTML)
    if (isset($_POST['gac_export_csv'])) {
        check_admin_referer('gac_export_csv_nonce', 'gac_export_csv_nonce_field');

        global $wpdb;
        $table_name = $wpdb->prefix . 'geo_access_logs';
        $results = $wpdb->get_results("SELECT ip, country, request_uri, user_agent, timestamp FROM {$table_name} ORDER BY timestamp DESC", ARRAY_A);

        nocache_headers();
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="geo-access-bloqueos-' . gmdate('Y-m-d') . '.csv"');

        $output = fopen('php://output', 'w');
        // BOM UTF-8 para compatibilidad con Excel
        fwrite($output, "\xEF\xBB\xBF");
        fputcsv($output, ['IP', 'País', 'URL Solicitada', 'User-Agent', 'Fecha']);

        if (is_array($results)) {
            foreach ($results as $row) {
                fputcsv($output, [
                    gac_csv_safe_cell($row['ip']),
                    gac_csv_safe_cell($row['country']),
                    gac_csv_safe_cell(isset($row['request_uri']) ? $row['request_uri'] : ''),
                    gac_csv_safe_cell(isset($row['user_agent']) ? $row['user_agent'] : ''),
                    gac_csv_safe_cell($row['timestamp']),
                ]);
            }
        }
        fclose($output);
        exit;
    }

    // 2. Limpiar registro de bloqueos
    if (isset($_POST['gac_clear_log'])) {
        check_admin_referer('gac_clear_log_nonce', 'gac_clear_log_nonce_field');

        global $wpdb;
        $table_name = $wpdb->prefix . 'geo_access_logs';
        $wpdb->query("TRUNCATE TABLE {$table_name}");

        wp_safe_redirect(add_query_arg(['gac_notice' => 'logs_cleared', 'gac_tab' => 'logs'], $redirect_url));
        exit;
    }

    // 3. Purgar caché geográfica (Transients)
    if (isset($_POST['gac_clear_cache'])) {
        check_admin_referer('gac_clear_cache_nonce', 'gac_clear_cache_nonce_field');

        global $wpdb;
        $patterns = [
            $wpdb->esc_like('_transient_gac_geo_') . '%',
            $wpdb->esc_like('_transient_timeout_gac_geo_') . '%',
            $wpdb->esc_like('_transient_gac_bot_dns_') . '%',
            $wpdb->esc_like('_transient_timeout_gac_bot_dns_') . '%',
        ];
        foreach ($patterns as $pattern) {
            $wpdb->query($wpdb->prepare("DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $pattern));
        }

        wp_safe_redirect(add_query_arg(['gac_notice' => 'cache_cleared', 'gac_tab' => 'logs'], $redirect_url));
        exit;
    }

    // 4. Guardar configuración principal
    if (isset($_POST['gac_save_settings'])) {
        check_admin_referer('gac_save_settings_nonce', 'gac_save_settings_nonce_field');

        $raw_mode = isset($_POST['gac_mode']) ? sanitize_text_field(wp_unslash($_POST['gac_mode'])) : 'blacklist';
        $mode = in_array($raw_mode, ['whitelist', 'blacklist'], true) ? $raw_mode : 'blacklist';

        $valid_codes = gac_get_valid_country_codes();
        $raw_countries = isset($_POST['gac_countries']) && is_array($_POST['gac_countries']) ? wp_unslash($_POST['gac_countries']) : [];
        $countries = [];
        foreach ($raw_countries as $code) {
            $code = strtoupper(trim(sanitize_text_field($code)));
            if (preg_match('/^[A-Z]{2}$/', $code) && isset($valid_codes[$code])) {
                $countries[] = $code;
            }
        }
        $countries = array_values(array_unique($countries));

        $block_message = isset($_POST['gac_block_message']) ? sanitize_text_field(wp_unslash($_POST['gac_block_message'])) : '';
        if ($block_message === '') {
            $block_message = '403: Acceso Denegado';
        }

        $raw_color = isset($_POST['gac_block_color']) ? sanitize_hex_color(wp_unslash($_POST['gac_block_color'])) : '';
        $block_color = !empty($raw_color) ? $raw_color : '#f87171';

        $allow_bots = isset($_POST['gac_allow_bots']) ? 1 : 0;
        $verify_bots_dns = isset($_POST['gac_verify_bots_dns']) ? 1 : 0;
        $trust_proxy_headers = isset($_POST['gac_trust_proxy_headers']) ? 1 : 0;
        $enable_debug = isset($_POST['gac_enable_debug']) ? 1 : 0;
        $log_retention_days = isset($_POST['gac_log_retention_days']) ? min(365, max(1, intval($_POST['gac_log_retention_days']))) : 30;

        $ip_whitelist = isset($_POST['gac_ip_whitelist']) ? gac_sanitize_ip_list(wp_unslash($_POST['gac_ip_whitelist'])) : '';
        $excluded_urls = isset($_POST['gac_excluded_urls']) ? gac_sanitize_url_list(wp_unslash($_POST['gac_excluded_urls'])) : '';

        $settings = [
            'mode'                => $mode,
            'countries'           => $countries,
            'block_message'       => $block_message,
            'block_color'         => $block_color,
            'allow_bots'          => $allow_bots,
            'verify_bots_dns'     => $verify_bots_dns,
            'trust_proxy_headers' => $trust_proxy_headers,
            'ip_whitelist'        => $ip_whitelist,
            'excluded_urls'       => $excluded_urls,
            'enable_debug'        => $enable_debug,
            'log_retention_days'  => $log_retention_days,
        ];

        update_option('gac_settings', $settings);

        $active_tab = isset($_POST['gac_active_tab']) ? sanitize_key(wp_unslash($_POST['gac_active_tab'])) : 'rules';
        if (!in_array($active_tab, ['rules', 'security', 'appearance'], true)) {
            $active_tab = 'rules';
        }

        wp_safe_redirect(add_query_arg(['gac_notice' => 'saved', 'gac_tab' => $active_tab], $redirect_url));
        exit;
    }
}
add_action('admin_init', 'gac_handle_admin_actions');
