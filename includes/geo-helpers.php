<?php
// Evita el acceso directo al archivo
if (!defined('ABSPATH')) {
    exit;
}

/**
 * Devuelve los valores por defecto de la configuración del plugin.
 *
 * @return array
 */
function gac_get_default_settings() {
    return [
        'mode'               => 'blacklist',
        'countries'          => [],
        'block_message'      => '403: Acceso Denegado',
        'block_color'        => '#f87171',
        'allow_bots'         => 1,
        'verify_bots_dns'    => 1,
        'trust_proxy_headers'=> 0,
        'ip_whitelist'       => '',
        'excluded_urls'      => '',
        'enable_debug'       => 0,
        'log_retention_days' => 30,
    ];
}

/**
 * Obtiene la configuración combinada con los valores por defecto.
 *
 * @return array
 */
function gac_get_settings() {
    return wp_parse_args(get_option('gac_settings', []), gac_get_default_settings());
}

/**
 * Verifica si una dirección IP (IPv4 o IPv6) pertenece a un rango CIDR o coincide exactamente.
 *
 * @param string $ip
 * @param string $cidr
 * @return bool
 */
function gac_ip_in_cidr($ip, $cidr) {
    $ip = trim($ip);
    $cidr = trim($cidr);

    if ($ip === '' || $cidr === '') {
        return false;
    }

    if (strpos($cidr, '/') === false) {
        return filter_var($ip, FILTER_VALIDATE_IP) && filter_var($cidr, FILTER_VALIDATE_IP) && inet_pton($ip) === inet_pton($cidr);
    }

    list($subnet, $mask) = explode('/', $cidr, 2);
    if (!filter_var($ip, FILTER_VALIDATE_IP) || !filter_var($subnet, FILTER_VALIDATE_IP)) {
        return false;
    }

    $ip_bin = inet_pton($ip);
    $subnet_bin = inet_pton($subnet);

    if ($ip_bin === false || $subnet_bin === false || strlen($ip_bin) !== strlen($subnet_bin)) {
        return false;
    }

    $max_bits = strlen($ip_bin) * 8;
    $mask = (int) $mask;
    if ($mask < 0 || $mask > $max_bits) {
        return false;
    }

    $full_bytes = intdiv($mask, 8);
    $remaining_bits = $mask % 8;

    if ($full_bytes > 0 && substr($ip_bin, 0, $full_bytes) !== substr($subnet_bin, 0, $full_bytes)) {
        return false;
    }

    if ($remaining_bits > 0) {
        $bitmask = (~((1 << (8 - $remaining_bits)) - 1)) & 0xFF;
        if ((ord($ip_bin[$full_bytes]) & $bitmask) !== (ord($subnet_bin[$full_bytes]) & $bitmask)) {
            return false;
        }
    }

    return true;
}

/**
 * Verifica si una IP coincide con alguna entrada (IP exacta o CIDR) de una lista multilínea.
 *
 * @param string $ip
 * @param string $list_text
 * @return bool
 */
function gac_is_ip_in_list($ip, $list_text) {
    if (empty($ip) || empty($list_text)) {
        return false;
    }

    $lines = preg_split('/\r\n|\r|\n/', (string) $list_text);
    foreach ($lines as $line) {
        $entry = trim(preg_replace('/\s*#.*$/', '', $line));
        if ($entry === '') {
            continue;
        }
        if (gac_ip_in_cidr($ip, $entry)) {
            return true;
        }
    }

    return false;
}

/**
 * Comprueba si la IP origen pertenece a los rangos oficiales de Cloudflare.
 *
 * @param string $ip
 * @return bool
 */
function gac_is_cloudflare_ip($ip) {
    $cf_ranges = [
        // IPv4
        '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
        '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
        '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
        '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
        // IPv6
        '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
        '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
    ];

    foreach ($cf_ranges as $range) {
        if (gac_ip_in_cidr($ip, $range)) {
            return true;
        }
    }

    return false;
}

/**
 * Obtiene la IP real del visitante protegiendo contra spoofing de cabeceras HTTP.
 *
 * @param array|null $options
 * @param bool       $allow_localhost_mock
 * @return string
 */
function gac_get_user_ip($options = null, $allow_localhost_mock = false) {
    if ($options === null) {
        $options = gac_get_settings();
    }

    $remote_addr = isset($_SERVER['REMOTE_ADDR']) ? trim($_SERVER['REMOTE_ADDR']) : '';
    $ip = $remote_addr;

    $is_trusted_cf = !empty($remote_addr) && gac_is_cloudflare_ip($remote_addr);
    $trust_proxy = !empty($options['trust_proxy_headers']);

    // Solo confiar en cabeceras de proxy si REMOTE_ADDR es Cloudflare o el usuario habilitó proxy de confianza
    if ($is_trusted_cf && !empty($_SERVER['HTTP_CF_CONNECTING_IP'])) {
        $candidate = trim($_SERVER['HTTP_CF_CONNECTING_IP']);
        if (filter_var($candidate, FILTER_VALIDATE_IP)) {
            $ip = $candidate;
        }
    } elseif ($trust_proxy) {
        $proxy_headers = ['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_CLIENT_IP'];
        foreach ($proxy_headers as $header) {
            if (!empty($_SERVER[$header])) {
                $raw = explode(',', $_SERVER[$header]);
                $candidate = trim($raw[0]);
                if (filter_var($candidate, FILTER_VALIDATE_IP)) {
                    $ip = $candidate;
                    break;
                }
            }
        }
    }

    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        $ip = filter_var($remote_addr, FILTER_VALIDATE_IP) ? $remote_addr : '';
    }

    // Solo simular IP en localhost si se solicita explícitamente para diagnóstico o WP_DEBUG local
    if ($allow_localhost_mock && in_array($ip, ['127.0.0.1', '::1'], true)) {
        return '8.8.8.8';
    }

    return $ip;
}

/**
 * Verifica mediante DNS inverso + directo (con caché) si una IP pertenece realmente a un buscador oficial.
 *
 * @param string $ip
 * @param array  $allowed_domains
 * @return bool
 */
function gac_verify_bot_rdns($ip, $allowed_domains) {
    if (!filter_var($ip, FILTER_VALIDATE_IP) || !function_exists('gethostbyaddr')) {
        return false;
    }

    $cache_key = 'gac_bot_dns_' . md5($ip . '|' . implode(',', $allowed_domains));
    $cached = get_transient($cache_key);
    if ($cached !== false) {
        return $cached === '1';
    }

    $verified = false;
    $hostname = @gethostbyaddr($ip);

    if ($hostname && $hostname !== $ip) {
        $hostname_lower = strtolower(rtrim($hostname, '.'));
        foreach ($allowed_domains as $domain) {
            $len = strlen($domain);
            if ($hostname_lower === $domain || (strlen($hostname_lower) > $len && substr($hostname_lower, -$len) === '.' . ltrim($domain, '.'))) {
                // Confirmar forward DNS
                $resolved_ip = @gethostbyname($hostname);
                if ($resolved_ip === $ip) {
                    $verified = true;
                    break;
                }
                // Soporte IPv6 / múltiples registros AAAA o A
                if (function_exists('dns_get_record')) {
                    $records = @dns_get_record($hostname, DNS_A | DNS_AAAA);
                    if (is_array($records)) {
                        foreach ($records as $rec) {
                            if ((!empty($rec['ip']) && $rec['ip'] === $ip) || (!empty($rec['ipv6']) && inet_pton($rec['ipv6']) === inet_pton($ip))) {
                                $verified = true;
                                break 2;
                            }
                        }
                    }
                }
            }
        }
    }

    set_transient($cache_key, $verified ? '1' : '0', DAY_IN_SECONDS);

    return $verified;
}

/**
 * Detecta si el visitante es un rastreador legítimo de motores de búsqueda o Google Ads.
 *
 * @param array|null $options
 * @return bool
 */
function gac_is_search_engine_or_bot($options = null) {
    if (empty($_SERVER['HTTP_USER_AGENT'])) {
        return false;
    }

    if ($options === null) {
        $options = gac_get_settings();
    }

    $user_agent = strtolower($_SERVER['HTTP_USER_AGENT']);
    $verify_dns = !empty($options['verify_bots_dns']);
    $user_ip = $verify_dns ? gac_get_user_ip($options) : '';

    // Bots con dominios rDNS oficiales verificables
    $verifiable_bots = [
        'adsbot-google'         => ['googlebot.com', 'google.com'],
        'googlebot'             => ['googlebot.com', 'google.com'],
        'mediapartners-google'  => ['googlebot.com', 'google.com'],
        'google-adwords'        => ['googlebot.com', 'google.com'],
        'google-read-aloud'     => ['googlebot.com', 'google.com'],
        'google-inspectiontool' => ['googlebot.com', 'google.com'],
        'storebot-google'       => ['googlebot.com', 'google.com'],
        'apis-google'           => ['googlebot.com', 'google.com'],
        'bingbot'               => ['search.msn.com'],
        'msnbot'                => ['search.msn.com'],
        'yandexbot'             => ['yandex.ru', 'yandex.com', 'yandex.net'],
        'applebot'              => ['applebot.apple.com'],
    ];

    foreach ($verifiable_bots as $bot => $domains) {
        if (strpos($user_agent, $bot) !== false) {
            if (!$verify_dns || empty($user_ip)) {
                return true;
            }
            return gac_verify_bot_rdns($user_ip, $domains);
        }
    }

    // Bots sociales / otros sin rDNS estándar unificado
    $social_bots = [
        'facebookexternalhit',
        'twitterbot',
        'whatsapp',
        'linkedinbot',
        'duckduckbot',
        'baiduspider',
    ];

    foreach ($social_bots as $bot) {
        if (strpos($user_agent, $bot) !== false) {
            return true;
        }
    }

    return false;
}

/**
 * Determina si se debe omitir la verificación de acceso para la petición actual.
 *
 * @param array $options
 * @return bool
 */
function gac_should_skip_check($options) {
    // 1. Usuarios logueados o área de administración
    if (is_user_logged_in() || is_admin()) {
        return true;
    }

    // 2. Cron de WordPress y AJAX
    if ((function_exists('wp_doing_cron') && wp_doing_cron()) || (function_exists('wp_doing_ajax') && wp_doing_ajax())) {
        return true;
    }

    // 3. Peticiones a la REST API
    if (defined('REST_REQUEST') && REST_REQUEST) {
        return true;
    }

    // 4. Endpoints críticos evaluados exclusivamente sobre el PATH (no query string)
    if (!empty($_SERVER['REQUEST_URI'])) {
        $parsed_path = wp_parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
        $path = strtolower(is_string($parsed_path) ? $parsed_path : '');

        if (
            strpos($path, '/wp-json/') === 0 ||
            $path === '/wp-json' ||
            substr($path, -11) === '/wp-cron.php' ||
            $path === '/wp-cron.php' ||
            substr($path, -11) === '/xmlrpc.php' ||
            $path === '/xmlrpc.php' ||
            $path === '/robots.txt' ||
            preg_match('#^/sitemap[^/]*\.xml$#i', $path)
        ) {
            return true;
        }

        // 5. Rutas excluidas personalizadas por el administrador
        if (!empty($options['excluded_urls'])) {
            $excluded_lines = preg_split('/\r\n|\r|\n/', (string) $options['excluded_urls']);
            foreach ($excluded_lines as $line) {
                $pattern = strtolower(trim($line));
                if ($pattern === '') {
                    continue;
                }
                if ($pattern[0] !== '/') {
                    $pattern = '/' . $pattern;
                }
                if ($path === $pattern || strpos($path, $pattern) === 0) {
                    return true;
                }
            }
        }
    }

    // 6. Whitelist de IPs / rangos CIDR
    $user_ip = gac_get_user_ip($options);
    if (!empty($options['ip_whitelist']) && gac_is_ip_in_list($user_ip, $options['ip_whitelist'])) {
        return true;
    }

    // 7. Omitir si es un bot permitido y pasa la verificación
    $allow_bots = isset($options['allow_bots']) ? (bool) $options['allow_bots'] : true;
    if ($allow_bots && gac_is_search_engine_or_bot($options)) {
        return true;
    }

    return false;
}

/**
 * Consulta una API externa para resolver el código de país de una IP (HTTPS primero, HTTP como respaldo).
 *
 * @param string $user_ip
 * @return array{country_code:string,is_wp_error:bool,response_code:int|null,api_response:string,provider:string}
 */
function gac_query_geo_api($user_ip) {
    $providers = [
        [
            'name' => 'country.is (HTTPS)',
            'url'  => "https://api.country.is/{$user_ip}",
            'key'  => 'country',
        ],
        [
            'name' => 'ipwho.is (HTTPS)',
            'url'  => "https://ipwho.is/{$user_ip}?fields=success,country_code,message",
            'key'  => 'country_code',
        ],
        [
            'name' => 'ip-api.com (HTTP)',
            'url'  => "http://ip-api.com/json/{$user_ip}?fields=status,message,countryCode",
            'key'  => 'countryCode',
        ],
    ];

    $last_result = [
        'country_code'  => '',
        'is_wp_error'   => false,
        'response_code' => null,
        'api_response'  => '',
        'provider'      => '',
    ];

    foreach ($providers as $provider) {
        $response = wp_remote_get($provider['url'], [
            'timeout'    => 2,
            'user-agent' => 'WordPress/' . get_bloginfo('version') . '; ' . home_url(),
        ]);

        $last_result['provider'] = $provider['name'];

        if (is_wp_error($response)) {
            $last_result['is_wp_error'] = true;
            $last_result['response_code'] = null;
            $last_result['api_response'] = $response->get_error_message();
            continue;
        }

        $code = (int) wp_remote_retrieve_response_code($response);
        $body = wp_remote_retrieve_body($response);
        $last_result['is_wp_error'] = false;
        $last_result['response_code'] = $code;
        $last_result['api_response'] = $body;

        if ($code === 200) {
            $data = json_decode($body, true);
            $field = $provider['key'];
            if (is_array($data) && !empty($data[$field]) && is_string($data[$field])) {
                $country = strtoupper(trim($data[$field]));
                if (preg_match('/^[A-Z]{2}$/', $country)) {
                    $last_result['country_code'] = $country;
                    return $last_result;
                }
            }
        }
    }

    return $last_result;
}

/**
 * Obtiene el código de país del usuario utilizando Cloudflare, caché o API externa.
 *
 * @param string $user_ip
 * @param array  $options
 * @param bool   $force_refresh
 * @return string Código de país en formato ISO (2 letras) o vacío.
 */
function gac_get_country_code($user_ip, $options, $force_refresh = false) {
    $enable_debug = !empty($options['enable_debug']);
    $remote_addr = isset($_SERVER['REMOTE_ADDR']) ? trim($_SERVER['REMOTE_ADDR']) : '';
    $is_trusted_cf = !empty($remote_addr) && gac_is_cloudflare_ip($remote_addr);

    // 1. Verificar cabecera nativa de Cloudflare solo si proviene de Cloudflare o proxy de confianza
    if (($is_trusted_cf || !empty($options['trust_proxy_headers'])) && !empty($_SERVER['HTTP_CF_IPCOUNTRY'])) {
        $cf_country = strtoupper(trim($_SERVER['HTTP_CF_IPCOUNTRY']));
        if ($cf_country !== 'XX' && $cf_country !== 'T1' && preg_match('/^[A-Z]{2}$/', $cf_country)) {
            if ($enable_debug) {
                update_option('gac_last_check_debug', [
                    'timestamp'     => current_time('mysql'),
                    'ip_detected'   => $user_ip,
                    'source'        => 'Cloudflare Header',
                    'is_wp_error'   => false,
                    'response_code' => 200,
                    'api_response'  => 'HTTP_CF_IPCOUNTRY=' . $cf_country,
                    'country_code'  => $cf_country,
                ], false);
            }
            return $cf_country;
        }
    }

    if (empty($user_ip) || !filter_var($user_ip, FILTER_VALIDATE_IP)) {
        return '';
    }

    // 2. Verificar caché local en Transients de WordPress (24 horas)
    $cache_key = 'gac_geo_' . md5($user_ip);
    $err_cache_key = 'gac_geo_err_' . md5($user_ip);

    if (!$force_refresh) {
        $cached_country = get_transient($cache_key);
        if (!empty($cached_country) && is_string($cached_country)) {
            if ($enable_debug) {
                update_option('gac_last_check_debug', [
                    'timestamp'     => current_time('mysql'),
                    'ip_detected'   => $user_ip,
                    'source'        => 'Caché Local (Transient)',
                    'is_wp_error'   => false,
                    'response_code' => 200,
                    'api_response'  => 'Resultado obtenido desde caché local.',
                    'country_code'  => $cached_country,
                ], false);
            }
            return $cached_country;
        }

        // Caché negativo corto (5 min) para evitar martillar APIs caídas o con rate-limit
        if (get_transient($err_cache_key) !== false) {
            return '';
        }
    }

    // 3. Consultar proveedores externos
    $api_result = gac_query_geo_api($user_ip);
    $user_country_code = $api_result['country_code'];

    if (!empty($user_country_code)) {
        set_transient($cache_key, $user_country_code, DAY_IN_SECONDS);
    } else {
        set_transient($err_cache_key, '1', 5 * MINUTE_IN_SECONDS);
    }

    if ($enable_debug) {
        update_option('gac_last_check_debug', [
            'timestamp'     => current_time('mysql'),
            'ip_detected'   => $user_ip,
            'source'        => 'API Externa (' . $api_result['provider'] . ')',
            'is_wp_error'   => $api_result['is_wp_error'],
            'response_code' => $api_result['response_code'],
            'api_response'  => $api_result['api_response'],
            'country_code'  => $user_country_code,
        ], false);
    }

    return $user_country_code;
}
