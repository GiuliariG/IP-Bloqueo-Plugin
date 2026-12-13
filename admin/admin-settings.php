<?php
// Evita el acceso directo al archivo
if (!defined('ABSPATH')) {
    exit;
}

require_once GAC_PLUGIN_DIR . 'admin/admin-actions.php';

/**
 * Convierte un código de país ISO de 2 letras en emoji de bandera.
 *
 * @param string $code
 * @return string
 */
if (!function_exists('gac_get_flag_emoji')) {
    function gac_get_flag_emoji($code) {
        $code = strtoupper(trim($code));
        if (strlen($code) !== 2 || !function_exists('mb_chr')) {
            return '🌐';
        }
        return mb_chr(127397 + ord($code[0]), 'UTF-8') . mb_chr(127397 + ord($code[1]), 'UTF-8');
    }
}

/**
 * Agrega el menú de administración para el plugin.
 *
 * @return void
 */
function gac_add_admin_menu() {
    add_options_page(
        __('Configuración de IP Access Control', 'geo-access-control'),
        __('IP Access Control', 'geo-access-control'),
        'manage_options',
        'geo-access-control',
        'gac_settings_page'
    );
}
add_action('admin_menu', 'gac_add_admin_menu');

/**
 * Renderiza la página de configuración del plugin.
 *
 * @return void
 */
function gac_settings_page() {
    if (!current_user_can('manage_options')) {
        return;
    }

    $options = gac_get_settings();
    $mode = $options['mode'];
    $selected_countries = (array) $options['countries'];
    $block_message = $options['block_message'];
    $block_color = $options['block_color'];
    $allow_bots = !empty($options['allow_bots']);
    $verify_bots_dns = !empty($options['verify_bots_dns']);
    $trust_proxy_headers = !empty($options['trust_proxy_headers']);
    $ip_whitelist = (string) $options['ip_whitelist'];
    $excluded_urls = (string) $options['excluded_urls'];
    $enable_debug = !empty($options['enable_debug']);
    $log_retention_days = intval($options['log_retention_days']);

    $countries = gac_get_countries_data();
    $valid_country_names = gac_get_valid_country_codes();

    // Pestaña activa
    $active_tab = isset($_GET['gac_tab']) ? sanitize_key(wp_unslash($_GET['gac_tab'])) : 'rules';
    if (!in_array($active_tab, ['rules', 'security', 'appearance', 'logs'], true)) {
        $active_tab = 'rules';
    }
    if (isset($_GET['paged']) || isset($_GET['gac_filter_country']) || isset($_GET['gac_filter_ip'])) {
        $active_tab = 'logs';
    }

    // Datos de entorno e IP actual del administrador
    $admin_ip = gac_get_user_ip($options, true);
    $cf_active = !empty($_SERVER['HTTP_CF_IPCOUNTRY']);
    $cf_country = $cf_active ? strtoupper(trim($_SERVER['HTTP_CF_IPCOUNTRY'])) : '';

    // Estadísticas de logs
    global $wpdb;
    $table_name = $wpdb->prefix . 'geo_access_logs';
    $total_all_logs = (int) $wpdb->get_var("SELECT COUNT(*) FROM {$table_name}");
    $top_countries = $wpdb->get_results("SELECT country, COUNT(*) AS total FROM {$table_name} GROUP BY country ORDER BY total DESC LIMIT 3");

    // Filtros de logs
    $filter_country = isset($_GET['gac_filter_country']) ? strtoupper(sanitize_text_field(wp_unslash($_GET['gac_filter_country']))) : '';
    $filter_ip = isset($_GET['gac_filter_ip']) ? sanitize_text_field(wp_unslash($_GET['gac_filter_ip'])) : '';

    $where_clauses = ['1=1'];
    $where_params = [];
    if ($filter_country !== '' && preg_match('/^[A-Z]{2}$/', $filter_country)) {
        $where_clauses[] = 'country = %s';
        $where_params[] = $filter_country;
    }
    if ($filter_ip !== '') {
        $where_clauses[] = 'ip LIKE %s';
        $where_params[] = '%' . $wpdb->esc_like($filter_ip) . '%';
    }
    $where_sql = implode(' AND ', $where_clauses);

    $per_page = 15;
    $current_page = isset($_GET['paged']) ? max(1, intval($_GET['paged'])) : 1;
    $offset = ($current_page - 1) * $per_page;

    if (!empty($where_params)) {
        $total_filtered_logs = (int) $wpdb->get_var($wpdb->prepare("SELECT COUNT(*) FROM {$table_name} WHERE {$where_sql}", $where_params));
        $query_params = array_merge($where_params, [$per_page, $offset]);
        $logs = $wpdb->get_results($wpdb->prepare("SELECT * FROM {$table_name} WHERE {$where_sql} ORDER BY timestamp DESC LIMIT %d OFFSET %d", $query_params));
    } else {
        $total_filtered_logs = $total_all_logs;
        $logs = $wpdb->get_results($wpdb->prepare("SELECT * FROM {$table_name} ORDER BY timestamp DESC LIMIT %d OFFSET %d", $per_page, $offset));
    }
    $total_pages = max(1, (int) ceil($total_filtered_logs / $per_page));
    ?>
    <div class="wrap gac-wrap">
        <!-- Encabezado Principal con Nombre, Versión y Autor del Plugin -->
        <div class="gac-plugin-header">
            <div class="gac-plugin-brand">
                <div class="gac-plugin-icon">
                    <span class="dashicons dashicons-shield-alt"></span>
                </div>
                <div class="gac-plugin-title-group">
                    <div class="gac-plugin-title-row">
                        <h1><?php echo esc_html(GAC_PLUGIN_NAME); ?></h1>
                        <span class="gac-version-pill">v<?php echo esc_html(GAC_VERSION); ?></span>
                    </div>
                    <p class="gac-plugin-meta">
                        <?php esc_html_e('Desarrollado por', 'geo-access-control'); ?>
                        <a href="<?php echo esc_url(GAC_PLUGIN_AUTHOR_URI); ?>" target="_blank" rel="noopener noreferrer">
                            <strong><?php echo esc_html(GAC_PLUGIN_AUTHOR); ?></strong>
                        </a>
                        <span class="gac-meta-sep">&bull;</span>
                        <span><?php esc_html_e('Control de Acceso Geográfico y Seguridad', 'geo-access-control'); ?></span>
                    </p>
                </div>
            </div>

            <div class="gac-header-kpis">
                <div class="gac-kpi-item">
                    <span class="gac-kpi-label"><?php esc_html_e('Modo Activo', 'geo-access-control'); ?></span>
                    <span class="gac-kpi-value gac-kpi-mode-<?php echo esc_attr($mode); ?>" id="gac-header-mode-kpi">
                        <?php echo $mode === 'whitelist' ? esc_html__('Lista Blanca', 'geo-access-control') : esc_html__('Lista Negra', 'geo-access-control'); ?>
                    </span>
                </div>
                <div class="gac-kpi-item">
                    <span class="gac-kpi-label"><?php esc_html_e('Países', 'geo-access-control'); ?></span>
                    <span class="gac-kpi-value" id="gac-header-countries-kpi"><?php echo count($selected_countries); ?></span>
                </div>
                <div class="gac-kpi-item">
                    <span class="gac-kpi-label"><?php esc_html_e('Cloudflare', 'geo-access-control'); ?></span>
                    <span class="gac-kpi-value <?php echo $cf_active ? 'gac-kpi-ok' : 'gac-kpi-muted'; ?>">
                        <?php echo $cf_active ? esc_html__('Activo', 'geo-access-control') . ' (' . esc_html($cf_country) . ')' : esc_html__('No detectado', 'geo-access-control'); ?>
                    </span>
                </div>
                <div class="gac-kpi-item">
                    <span class="gac-kpi-label"><?php esc_html_e('Bloqueos', 'geo-access-control'); ?></span>
                    <span class="gac-kpi-value"><?php echo esc_html(number_format_i18n($total_all_logs)); ?></span>
                </div>
            </div>
        </div>

        <?php
        // Mensajes de confirmación tras acciones POST (PRG)
        if (isset($_GET['gac_notice'])) {
            $notice = sanitize_key(wp_unslash($_GET['gac_notice']));
            $messages = [
                'saved'         => __('Configuración guardada exitosamente.', 'geo-access-control'),
                'logs_cleared'  => __('Registro de bloqueos limpiado exitosamente.', 'geo-access-control'),
                'cache_cleared' => __('Caché geográfica y de DNS purgada exitosamente.', 'geo-access-control'),
            ];
            if (isset($messages[$notice])) {
                echo '<div class="notice notice-success is-dismissible gac-notice"><p>' . esc_html($messages[$notice]) . '</p></div>';
            }
        }

        // Advertencia de lista blanca vacía
        if ($mode === 'whitelist' && empty($selected_countries)) {
            echo '<div class="notice notice-warning gac-notice"><p><strong>' . esc_html__('Atención:', 'geo-access-control') . '</strong> ' . esc_html__('El modo Lista Blanca está activo sin ningún país seleccionado. Todos los visitantes no autenticados serán bloqueados.', 'geo-access-control') . '</p></div>';
        }
        ?>

        <!-- Navegación Principal por Pestañas -->
        <nav class="gac-main-nav" aria-label="<?php esc_attr_e('Secciones del plugin', 'geo-access-control'); ?>">
            <button type="button" class="gac-main-tab <?php echo $active_tab === 'rules' ? 'is-active' : ''; ?>" data-main-tab="rules">
                <span class="dashicons dashicons-admin-site-alt3"></span>
                <?php esc_html_e('Reglas y Países', 'geo-access-control'); ?>
            </button>
            <button type="button" class="gac-main-tab <?php echo $active_tab === 'security' ? 'is-active' : ''; ?>" data-main-tab="security">
                <span class="dashicons dashicons-lock"></span>
                <?php esc_html_e('Exclusiones y Seguridad', 'geo-access-control'); ?>
            </button>
            <button type="button" class="gac-main-tab <?php echo $active_tab === 'appearance' ? 'is-active' : ''; ?>" data-main-tab="appearance">
                <span class="dashicons dashicons-art"></span>
                <?php esc_html_e('Apariencia y Sistema', 'geo-access-control'); ?>
            </button>
            <button type="button" class="gac-main-tab <?php echo $active_tab === 'logs' ? 'is-active' : ''; ?>" data-main-tab="logs">
                <span class="dashicons dashicons-list-view"></span>
                <?php esc_html_e('Registros y Diagnóstico', 'geo-access-control'); ?>
                <?php if ($total_all_logs > 0): ?>
                    <span class="gac-main-tab-count"><?php echo esc_html($total_all_logs); ?></span>
                <?php endif; ?>
            </button>
        </nav>

        <!-- Formulario Unificado de Configuración (Tabs 1, 2 y 3) -->
        <form method="post" id="gac-settings-form">
            <?php wp_nonce_field('gac_save_settings_nonce', 'gac_save_settings_nonce_field'); ?>
            <input type="hidden" name="gac_active_tab" id="gac-active-tab-input" value="<?php echo esc_attr(in_array($active_tab, ['rules', 'security', 'appearance'], true) ? $active_tab : 'rules'); ?>">

            <!-- TAB 1: REGLAS Y PAÍSES -->
            <div class="gac-tab-panel <?php echo $active_tab === 'rules' ? 'is-active' : ''; ?>" data-tab-panel="rules">
                <div class="gac-section">
                    <h2><?php esc_html_e('Modo de Control Geográfico', 'geo-access-control'); ?></h2>
                    <div class="gac-mode-cards">
                        <label class="gac-mode-card <?php echo $mode === 'whitelist' ? 'is-selected' : ''; ?>">
                            <input type="radio" name="gac_mode" value="whitelist" <?php checked('whitelist', $mode); ?>>
                            <div class="gac-mode-card-body">
                                <span class="gac-mode-card-title">🛡️ <?php esc_html_e('Lista Blanca (Whitelist)', 'geo-access-control'); ?></span>
                                <span class="gac-mode-card-desc"><?php esc_html_e('Permitir acceso únicamente a los países seleccionados. El resto del mundo será bloqueado.', 'geo-access-control'); ?></span>
                            </div>
                        </label>
                        <label class="gac-mode-card <?php echo $mode === 'blacklist' ? 'is-selected' : ''; ?>">
                            <input type="radio" name="gac_mode" value="blacklist" <?php checked('blacklist', $mode); ?>>
                            <div class="gac-mode-card-body">
                                <span class="gac-mode-card-title">🚫 <?php esc_html_e('Lista Negra (Blacklist)', 'geo-access-control'); ?></span>
                                <span class="gac-mode-card-desc"><?php esc_html_e('Bloquear a los países seleccionados. El resto del mundo podrá navegar con normalidad.', 'geo-access-control'); ?></span>
                            </div>
                        </label>
                    </div>

                    <div id="gac-whitelist-warning" class="gac-inline-alert gac-alert-warning" style="<?php echo ($mode === 'whitelist' && empty($selected_countries)) ? '' : 'display:none;'; ?>">
                        ⚠️ <?php esc_html_e('Has seleccionado Lista Blanca pero no hay ningún país marcado. Si guardas así, se bloqueará todo el tráfico externo.', 'geo-access-control'); ?>
                    </div>

                    <!-- Selector de Países Optimizado -->
                    <div class="gac-country-selector-wrap">
                        <div class="gac-selector-header">
                            <div class="gac-mode-badge-wrap">
                                <span id="gac-mode-indicator" class="gac-badge gac-badge-<?php echo esc_attr($mode); ?>">
                                    <?php echo $mode === 'whitelist' ? '🛡️ LISTA BLANCA (Solo permitidos)' : '🚫 LISTA NEGRA (Bloqueados)'; ?>
                                </span>
                                <span class="gac-selection-counter">
                                    <strong id="gac-selected-count"><?php echo count($selected_countries); ?></strong> <?php esc_html_e('seleccionados', 'geo-access-control'); ?>
                                </span>
                            </div>
                            <p class="description" id="gac-mode-desc">
                                <?php echo $mode === 'whitelist'
                                    ? 'En Lista Blanca, <strong>solo</strong> los países seleccionados tendrán acceso al sitio. El resto del mundo verá la pantalla de bloqueo.'
                                    : 'En Lista Negra, los visitantes de los países seleccionados serán <strong>bloqueados</strong>. El resto del mundo podrá acceder con normalidad.'; ?>
                            </p>
                        </div>

                        <!-- Presets y Acciones Rápidas -->
                        <div class="gac-presets-container">
                            <span class="gac-presets-title">⚡ <?php esc_html_e('Selecciones Rápidas:', 'geo-access-control'); ?></span>
                            <div class="gac-presets-buttons">
                                <button type="button" class="button gac-preset-btn" data-preset="latam">🌎 Latinoamérica</button>
                                <button type="button" class="button gac-preset-btn" data-preset="hispanos">🇪🇸 Hispanohablantes</button>
                                <button type="button" class="button gac-preset-btn" data-preset="north_america">🇺🇸 Norteamérica</button>
                                <button type="button" class="button gac-preset-btn" data-preset="eu">🇪🇺 Unión Europea</button>
                                <button type="button" class="button gac-preset-btn" data-action="invert">🔄 Invertir</button>
                                <button type="button" class="button gac-preset-btn" data-action="select_all">✅ Todos</button>
                                <button type="button" class="button gac-preset-btn gac-btn-danger" data-action="clear_all">❌ Desmarcar Todos</button>
                            </div>
                        </div>

                        <!-- Caja de resumen de Países Seleccionados (Pills) -->
                        <div class="gac-selected-pills-box">
                            <div class="gac-selected-pills-header">
                                <span><strong><?php esc_html_e('Países actualmente seleccionados:', 'geo-access-control'); ?></strong> <?php esc_html_e('(haz clic en la ✕ para quitar)', 'geo-access-control'); ?></span>
                            </div>
                            <div id="gac-selected-pills" class="gac-selected-pills-list"></div>
                        </div>

                        <!-- Barra de Filtros: Buscador + Pestañas de Continente -->
                        <div class="gac-filter-toolbar">
                            <div class="gac-search-box">
                                <span class="dashicons dashicons-search gac-search-icon"></span>
                                <input type="text" id="gac-country-search" placeholder="<?php esc_attr_e('Buscar país en español, inglés o código ISO (ej. México, Spain, Panama, US)...', 'geo-access-control'); ?>" class="gac-search-input">
                                <button type="button" id="gac-clear-search" class="gac-clear-search-btn" title="<?php esc_attr_e('Limpiar', 'geo-access-control'); ?>">&times;</button>
                            </div>

                            <div class="gac-tabs-bar" id="gac-tabs-bar">
                                <button type="button" class="gac-tab-btn active" data-continent="all">
                                    🌐 <?php esc_html_e('Todos', 'geo-access-control'); ?> <span class="gac-tab-badge" id="tab-count-all">0</span>
                                </button>
                                <?php
                                $continent_names_es = [
                                    'Africa'        => 'África',
                                    'Antarctica'    => 'Antártida',
                                    'Asia'          => 'Asia',
                                    'Europe'        => 'Europa',
                                    'North America' => 'América del Norte',
                                    'Oceania'       => 'Oceanía',
                                    'South America' => 'América del Sur',
                                ];
                                $continent_icons = [
                                    'Africa'        => '🌍',
                                    'Antarctica'    => '❄️',
                                    'Asia'          => '🌏',
                                    'Europe'        => '🇪🇺',
                                    'North America' => '🌎',
                                    'Oceania'       => '🏝️',
                                    'South America' => '🌎',
                                ];
                                foreach ($countries as $continent => $country_list):
                                    $c_label = isset($continent_names_es[$continent]) ? $continent_names_es[$continent] : $continent;
                                    $c_icon = isset($continent_icons[$continent]) ? $continent_icons[$continent] : '🌐';
                                ?>
                                    <button type="button" class="gac-tab-btn" data-continent="<?php echo esc_attr($continent); ?>">
                                        <?php echo esc_html($c_icon . ' ' . $c_label); ?>
                                        <span class="gac-tab-badge" data-tab-continent="<?php echo esc_attr($continent); ?>">0</span>
                                    </button>
                                <?php endforeach; ?>
                            </div>
                        </div>

                        <!-- Cuadrícula de Tarjetas de Países -->
                        <div class="gac-countries-grid-wrap">
                            <div class="gac-countries-grid" id="gac-countries-grid">
                                <?php foreach ($countries as $continent => $country_list): ?>
                                    <?php foreach ($country_list as $code => $names):
                                        $flag = gac_get_flag_emoji($code);
                                        $is_checked = in_array($code, $selected_countries, true);
                                        $name_es = $names['es'];
                                        $name_en = $names['en'];
                                    ?>
                                        <label class="gac-country-card <?php echo $is_checked ? 'is-selected' : ''; ?>"
                                               data-continent="<?php echo esc_attr($continent); ?>"
                                               data-code="<?php echo esc_attr($code); ?>"
                                               data-name="<?php echo esc_attr($name_es); ?>"
                                               data-aliases="<?php echo esc_attr($name_es . ' ' . $name_en); ?>">
                                            <input type="checkbox" name="gac_countries[]" value="<?php echo esc_attr($code); ?>" <?php checked($is_checked); ?> class="gac-country-checkbox">
                                            <span class="gac-card-flag"><?php echo $flag; ?></span>
                                            <span class="gac-card-name"><?php echo esc_html($name_es); ?></span>
                                            <span class="gac-card-code"><?php echo esc_html($code); ?></span>
                                        </label>
                                    <?php endforeach; ?>
                                <?php endforeach; ?>
                            </div>
                            <div id="gac-no-results" class="gac-no-results" style="display: none;">
                                <p>🔍 <?php esc_html_e('No se encontraron países con ese nombre o código.', 'geo-access-control'); ?></p>
                            </div>
                        </div>
                    </div>
                </div>
            </div>

            <!-- TAB 2: EXCLUSIONES Y SEGURIDAD -->
            <div class="gac-tab-panel <?php echo $active_tab === 'security' ? 'is-active' : ''; ?>" data-tab-panel="security">
                <div class="gac-section">
                    <h2><?php esc_html_e('Exclusiones y Seguridad Anti-Evasión', 'geo-access-control'); ?></h2>
                    <table class="form-table">
                        <tr>
                            <th scope="row"><label for="gac_ip_whitelist"><?php esc_html_e('Lista Blanca de IPs / CIDR', 'geo-access-control'); ?></label></th>
                            <td>
                                <textarea id="gac_ip_whitelist" name="gac_ip_whitelist" rows="5" class="large-text code" placeholder="190.10.20.30&#10;203.0.113.0/24&#10;2001:db8::/32"><?php echo esc_textarea($ip_whitelist); ?></textarea>
                                <p class="description">
                                    <?php esc_html_e('Una IP o rango CIDR por línea. Estas IPs nunca serán bloqueadas (útil para tu oficina, desarrolladores o webhooks externos como Stripe/PayPal). Tu IP actual detectada:', 'geo-access-control'); ?>
                                    <code><?php echo esc_html($admin_ip ? $admin_ip : 'N/A'); ?></code>
                                </p>
                            </td>
                        </tr>
                        <tr>
                            <th scope="row"><label for="gac_excluded_urls"><?php esc_html_e('Rutas / URLs Excluidas', 'geo-access-control'); ?></label></th>
                            <td>
                                <textarea id="gac_excluded_urls" name="gac_excluded_urls" rows="4" class="large-text code" placeholder="/politica-de-privacidad&#10;/webhook-pagos/"><?php echo esc_textarea($excluded_urls); ?></textarea>
                                <p class="description"><?php esc_html_e('Una ruta por línea (debe comenzar con /). Cualquier URL cuya ruta coincida o empiece por estos prefijos omitirá el bloqueo geográfico.', 'geo-access-control'); ?></p>
                            </td>
                        </tr>
                        <tr>
                            <th scope="row"><?php esc_html_e('Google Ads y Buscadores', 'geo-access-control'); ?></th>
                            <td>
                                <label>
                                    <input type="checkbox" name="gac_allow_bots" value="1" <?php checked($allow_bots); ?>>
                                    <strong><?php esc_html_e('Permitir rastreadores legítimos (Google Ads, AdsBot, Googlebot, Bing, etc.)', 'geo-access-control'); ?></strong>
                                </label>
                                <p class="description"><?php esc_html_e('Recomendado: evita rechazos en Google Ads ("Destino no funciona / HTTP 403") y protege el SEO aunque EE. UU. esté bloqueado.', 'geo-access-control'); ?></p>
                                <br>
                                <label>
                                    <input type="checkbox" name="gac_verify_bots_dns" value="1" <?php checked($verify_bots_dns); ?>>
                                    <strong><?php esc_html_e('Verificar identidad de Googlebot / Bingbot / Applebot / Yandex por rDNS (Anti-Spoofing)', 'geo-access-control'); ?></strong>
                                </label>
                                <p class="description"><?php esc_html_e('Comprueba mediante DNS inverso y directo (cacheado 24h) que el bot realmente pertenece a Google/Bing/Apple/Yandex para evitar que usuarios falsifiquen el User-Agent.', 'geo-access-control'); ?></p>
                            </td>
                        </tr>
                        <tr>
                            <th scope="row"><?php esc_html_e('Cabeceras de Proxy', 'geo-access-control'); ?></th>
                            <td>
                                <label>
                                    <input type="checkbox" name="gac_trust_proxy_headers" value="1" <?php checked($trust_proxy_headers); ?>>
                                    <strong><?php esc_html_e('Confiar en cabeceras X-Forwarded-For / HTTP_CLIENT_IP (Proxies personalizados)', 'geo-access-control'); ?></strong>
                                </label>
                                <p class="description"><?php esc_html_e('Por seguridad, Cloudflare se valida automáticamente por sus rangos IP oficiales. Activa esta opción solo si tu servidor está detrás de un balanceador de carga o proxy inverso propio (Nginx, AWS ALB, etc.).', 'geo-access-control'); ?></p>
                            </td>
                        </tr>
                    </table>
                </div>
            </div>

            <!-- TAB 3: APARIENCIA Y SISTEMA -->
            <div class="gac-tab-panel <?php echo $active_tab === 'appearance' ? 'is-active' : ''; ?>" data-tab-panel="appearance">
                <div class="gac-section">
                    <h2><?php esc_html_e('Pantalla de Bloqueo y Mantenimiento', 'geo-access-control'); ?></h2>
                    <div class="gac-appearance-grid">
                        <div>
                            <table class="form-table">
                                <tr>
                                    <th scope="row"><label for="gac_block_message"><?php esc_html_e('Mensaje de Bloqueo', 'geo-access-control'); ?></label></th>
                                    <td>
                                        <input type="text" id="gac_block_message" name="gac_block_message" value="<?php echo esc_attr($block_message); ?>" class="regular-text">
                                        <p class="description"><?php esc_html_e('Texto mostrado en la pantalla HTTP 403.', 'geo-access-control'); ?></p>
                                    </td>
                                </tr>
                                <tr>
                                    <th scope="row"><label for="gac_block_color"><?php esc_html_e('Color de Fondo', 'geo-access-control'); ?></label></th>
                                    <td>
                                        <input type="text" id="gac_block_color" name="gac_block_color" value="<?php echo esc_attr($block_color); ?>" class="gac-color-picker">
                                        <p class="description"><?php esc_html_e('Color de fondo de la pantalla de bloqueo.', 'geo-access-control'); ?></p>
                                    </td>
                                </tr>
                                <tr>
                                    <th scope="row"><label for="gac_log_retention_days"><?php esc_html_e('Retención de Logs', 'geo-access-control'); ?></label></th>
                                    <td>
                                        <input type="number" id="gac_log_retention_days" name="gac_log_retention_days" value="<?php echo esc_attr($log_retention_days); ?>" min="1" max="365" class="small-text"> <?php esc_html_e('días', 'geo-access-control'); ?>
                                        <p class="description"><?php esc_html_e('Los registros más antiguos se eliminan automáticamente cada día (máx. 5.000 filas).', 'geo-access-control'); ?></p>
                                    </td>
                                </tr>
                                <tr>
                                    <th scope="row"><?php esc_html_e('Modo Diagnóstico', 'geo-access-control'); ?></th>
                                    <td>
                                        <label>
                                            <input type="checkbox" name="gac_enable_debug" value="1" <?php checked($enable_debug); ?>>
                                            <strong><?php esc_html_e('Habilitar registro de diagnóstico en tiempo real', 'geo-access-control'); ?></strong>
                                        </label>
                                        <p class="description"><?php esc_html_e('Registra la última visita no administrativa en Diagnóstico. Mantener desactivado en producción con alto tráfico.', 'geo-access-control'); ?></p>
                                    </td>
                                </tr>
                            </table>
                        </div>
                        <div class="gac-preview-column">
                            <span class="gac-preview-label"><?php esc_html_e('Vista previa de pantalla 403', 'geo-access-control'); ?></span>
                            <div id="gac-block-preview" class="gac-block-preview" style="background-color: <?php echo esc_attr($block_color); ?>;">
                                <div class="gac-block-preview-card">
                                    <h3 id="gac-block-preview-text"><?php echo esc_html($block_message); ?></h3>
                                </div>
                            </div>
                        </div>
                    </div>
                </div>
            </div>

            <!-- Barra de Guardado Persistente para los Tabs de Configuración -->
            <div class="gac-save-bar" id="gac-save-bar" style="<?php echo $active_tab === 'logs' ? 'display:none;' : ''; ?>">
                <?php submit_button(__('Guardar Configuración', 'geo-access-control'), 'primary large', 'gac_save_settings', false); ?>
            </div>
        </form>

        <!-- TAB 4: REGISTROS Y DIAGNÓSTICO (fuera del form principal para evitar formularios anidados) -->
        <div class="gac-tab-panel <?php echo $active_tab === 'logs' ? 'is-active' : ''; ?>" data-tab-panel="logs">
            <div class="gac-section">
                <h2><?php esc_html_e('Registro de Bloqueos', 'geo-access-control'); ?></h2>

                <?php if (!empty($top_countries)): ?>
                    <div class="gac-stats-strip">
                        <span class="gac-stats-title"><?php esc_html_e('Top países bloqueados:', 'geo-access-control'); ?></span>
                        <?php foreach ($top_countries as $tc):
                            $tc_name = isset($valid_country_names[$tc->country]) ? $valid_country_names[$tc->country] : $tc->country;
                        ?>
                            <span class="gac-stat-chip">
                                <?php echo esc_html(gac_get_flag_emoji($tc->country) . ' ' . $tc_name); ?>
                                <strong>(<?php echo esc_html(number_format_i18n($tc->total)); ?>)</strong>
                            </span>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>

                <div class="gac-log-toolbar">
                    <form method="get" class="gac-filter-form">
                        <input type="hidden" name="page" value="geo-access-control">
                        <input type="hidden" name="gac_tab" value="logs">
                        <input type="text" name="gac_filter_ip" value="<?php echo esc_attr($filter_ip); ?>" placeholder="<?php esc_attr_e('Filtrar por IP...', 'geo-access-control'); ?>" class="regular-text" style="max-width: 170px;">
                        <input type="text" name="gac_filter_country" value="<?php echo esc_attr($filter_country); ?>" placeholder="<?php esc_attr_e('País (ej. US)', 'geo-access-control'); ?>" maxlength="2" style="width: 105px; text-transform: uppercase;">
                        <button type="submit" class="button"><?php esc_html_e('Filtrar', 'geo-access-control'); ?></button>
                        <?php if ($filter_ip !== '' || $filter_country !== ''): ?>
                            <a href="<?php echo esc_url(admin_url('options-general.php?page=geo-access-control&gac_tab=logs')); ?>" class="button"><?php esc_html_e('Restablecer', 'geo-access-control'); ?></a>
                        <?php endif; ?>
                    </form>

                    <div class="gac-log-controls">
                        <form method="post" class="gac-inline-form">
                            <?php wp_nonce_field('gac_export_csv_nonce', 'gac_export_csv_nonce_field'); ?>
                            <button type="submit" name="gac_export_csv" class="button button-secondary">📥 <?php esc_html_e('Exportar a CSV', 'geo-access-control'); ?></button>
                        </form>
                        <form method="post" class="gac-inline-form" onsubmit="return confirm('<?php echo esc_js(__('¿Estás seguro de que quieres limpiar todo el registro de bloqueos?', 'geo-access-control')); ?>');">
                            <?php wp_nonce_field('gac_clear_log_nonce', 'gac_clear_log_nonce_field'); ?>
                            <button type="submit" name="gac_clear_log" class="button button-secondary">🗑️ <?php esc_html_e('Limpiar Registro', 'geo-access-control'); ?></button>
                        </form>
                    </div>
                </div>

                <?php if (empty($logs)): ?>
                    <p class="gac-empty-log"><?php esc_html_e('No hay registros de bloqueos que coincidan.', 'geo-access-control'); ?></p>
                <?php else: ?>
                    <table class="wp-list-table widefat striped gac-logs-table">
                        <thead>
                            <tr>
                                <th><?php esc_html_e('IP', 'geo-access-control'); ?></th>
                                <th><?php esc_html_e('País', 'geo-access-control'); ?></th>
                                <th><?php esc_html_e('URL Solicitada', 'geo-access-control'); ?></th>
                                <th><?php esc_html_e('Fecha y Hora', 'geo-access-control'); ?></th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($logs as $log):
                                $c_code = strtoupper($log->country);
                                $c_name = isset($valid_country_names[$c_code]) ? $valid_country_names[$c_code] : $c_code;
                                $req_uri = isset($log->request_uri) ? $log->request_uri : '';
                            ?>
                                <tr>
                                    <td><code><?php echo esc_html($log->ip); ?></code></td>
                                    <td><?php echo esc_html(gac_get_flag_emoji($c_code) . ' ' . $c_name . ' (' . $c_code . ')'); ?></td>
                                    <td class="gac-log-uri" title="<?php echo esc_attr($req_uri); ?>"><?php echo $req_uri !== '' ? esc_html($req_uri) : '<span class="gac-muted">—</span>'; ?></td>
                                    <td><?php echo esc_html($log->timestamp); ?></td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                    <?php
                    $pagination_args = [
                        'base'      => add_query_arg(['paged' => '%#%', 'gac_tab' => 'logs']),
                        'format'    => '',
                        'total'     => $total_pages,
                        'current'   => $current_page,
                        'prev_text' => __('&laquo; Anterior', 'geo-access-control'),
                        'next_text' => __('Siguiente &raquo;', 'geo-access-control'),
                    ];
                    $links = paginate_links($pagination_args);
                    if ($links) {
                        echo '<div class="gac-pagination">' . wp_kses_post($links) . '</div>';
                    }
                    ?>
                <?php endif; ?>
            </div>

            <!-- Sección de Diagnóstico -->
            <div class="gac-section">
                <div class="gac-diag-header">
                    <div>
                        <h2><?php esc_html_e('Información de Diagnóstico y Entorno', 'geo-access-control'); ?></h2>
                        <p><?php esc_html_e('Verifica la detección de IPs, cabeceras de Cloudflare y caché geográfica.', 'geo-access-control'); ?></p>
                    </div>
                    <form method="post" class="gac-inline-form">
                        <?php wp_nonce_field('gac_clear_cache_nonce', 'gac_clear_cache_nonce_field'); ?>
                        <button type="submit" name="gac_clear_cache" class="button button-secondary">🧹 <?php esc_html_e('Purgar Caché Geográfica', 'geo-access-control'); ?></button>
                    </form>
                </div>

                <?php if (!$enable_debug): ?>
                    <div class="gac-inline-alert gac-alert-info">
                        <strong><?php esc_html_e('Modo diagnóstico desactivado:', 'geo-access-control'); ?></strong>
                        <?php esc_html_e('Para optimizar el rendimiento, el registro en vivo está apagado. Actívalo en "Apariencia y Sistema" si necesitas auditar peticiones.', 'geo-access-control'); ?>
                    </div>
                <?php else: ?>
                    <div class="gac-inline-alert gac-alert-warning">
                        <strong><?php esc_html_e('Modo diagnóstico ACTIVO:', 'geo-access-control'); ?></strong>
                        <?php esc_html_e('Registrando los datos de la última visita no administrativa.', 'geo-access-control'); ?>
                    </div>
                <?php endif; ?>

                <div class="gac-inline-alert gac-alert-neutral">
                    <strong><?php esc_html_e('Nota sobre caché de página:', 'geo-access-control'); ?></strong>
                    <?php esc_html_e('Si utilizas caché estática completa (WP Rocket, LiteSpeed, Nginx FastCGI o Cloudflare APO), las páginas cacheadas se sirven antes de que WordPress ejecute PHP. Asegúrate de excluir o segmentar por país si usas caché agresiva.', 'geo-access-control'); ?>
                </div>

                <table class="form-table">
                    <tr>
                        <th scope="row"><?php esc_html_e('Detección de Cloudflare', 'geo-access-control'); ?></th>
                        <td>
                            <?php if ($cf_active): ?>
                                <span class="gac-status-ok">&#10004; <?php esc_html_e('Activo', 'geo-access-control'); ?></span>
                                (<?php esc_html_e('País reportado:', 'geo-access-control'); ?> <code><?php echo esc_html($cf_country); ?></code>)
                            <?php else: ?>
                                <span class="gac-muted"><?php esc_html_e('No detectado', 'geo-access-control'); ?></span>
                                (<?php esc_html_e('Se utiliza caché local Transients y APIs HTTPS/HTTP de respaldo', 'geo-access-control'); ?>)
                            <?php endif; ?>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><?php esc_html_e('Tu IP actual', 'geo-access-control'); ?></th>
                        <td><code><?php echo esc_html($admin_ip ? $admin_ip : __('Desconocida', 'geo-access-control')); ?></code></td>
                    </tr>
                    <?php $last_check = get_option('gac_last_check_debug'); ?>
                    <?php if ($last_check && is_array($last_check)): ?>
                        <tr>
                            <th scope="row"><?php esc_html_e('Fecha de última visita auditada', 'geo-access-control'); ?></th>
                            <td><?php echo isset($last_check['timestamp']) ? esc_html($last_check['timestamp']) : ''; ?></td>
                        </tr>
                        <tr>
                            <th scope="row"><?php esc_html_e('Origen de resolución', 'geo-access-control'); ?></th>
                            <td><code><?php echo isset($last_check['source']) ? esc_html($last_check['source']) : 'API'; ?></code></td>
                        </tr>
                        <tr>
                            <th scope="row"><?php esc_html_e('IP auditada', 'geo-access-control'); ?></th>
                            <td><code><?php echo isset($last_check['ip_detected']) ? esc_html($last_check['ip_detected']) : ''; ?></code></td>
                        </tr>
                        <tr>
                            <th scope="row"><?php esc_html_e('¿Error de conexión API?', 'geo-access-control'); ?></th>
                            <td><?php echo !empty($last_check['is_wp_error']) ? '<span class="gac-status-err">' . esc_html__('Sí', 'geo-access-control') . '</span>' : esc_html__('No', 'geo-access-control'); ?></td>
                        </tr>
                        <tr>
                            <th scope="row"><?php esc_html_e('Código de respuesta API', 'geo-access-control'); ?></th>
                            <td><code><?php echo isset($last_check['response_code']) ? esc_html($last_check['response_code']) : ''; ?></code></td>
                        </tr>
                        <tr>
                            <th scope="row"><?php esc_html_e('Respuesta / Detalle', 'geo-access-control'); ?></th>
                            <td><pre class="gac-debug-pre"><?php echo isset($last_check['api_response']) ? esc_html($last_check['api_response']) : ''; ?></pre></td>
                        </tr>
                        <tr>
                            <th scope="row"><?php esc_html_e('Código de país extraído', 'geo-access-control'); ?></th>
                            <td><code><?php echo isset($last_check['country_code']) ? esc_html($last_check['country_code']) : ''; ?></code></td>
                        </tr>
                    <?php endif; ?>
                </table>
            </div>
        </div>
    </div>
    <?php
}
