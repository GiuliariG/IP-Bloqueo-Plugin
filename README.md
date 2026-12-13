# IP Access Control

Plugin para WordPress de control de acceso geográfico por país (**Lista Blanca** y **Lista Negra**), con protección anti-spoofing de IP y bots, exclusión de IPs/CIDR y rutas personalizadas, vista previa de pantalla HTTP 403 y registro de bloqueos exportable a CSV.

- **Versión:** `2.3.0`
- **Autor:** [GIULIARI'S DESIGN](https://giuliaridesign.net)
- **Licencia:** GPLv2 o posterior
- **Text Domain:** `geo-access-control`

---

## Características principales

- **Modos de control geográfico:**
  - **Lista Blanca (Whitelist):** permite el acceso únicamente a los países seleccionados.
  - **Lista Negra (Blacklist):** bloquea el acceso a los países seleccionados.
- **Selector de países optimizado:**
  - Agrupación por continentes, *presets* rápidos (Latinoamérica, Hispanohablantes, Norteamérica, Unión Europea), selección masiva e inversión.
  - Buscador bilingüe (español, inglés y código ISO-2) insensible a tildes.
- **Detección de IP y protección Anti-Spoofing:**
  - Soporte nativo para Cloudflare (`HTTP_CF_CONNECTING_IP` y `HTTP_CF_IPCOUNTRY`) validando los rangos IP oficiales de Cloudflare.
  - Opción para confiar en cabeceras `X-Forwarded-For` / `HTTP_CLIENT_IP` detrás de proxies inversos propios.
- **Protección SEO y Google Ads:**
  - Permite el paso de rastreadores legítimos (`Googlebot`, `AdsBot-Google`, `Bingbot`, `Applebot`, `Yandexbot`, etc.).
  - Verificación opcional mediante **rDNS** (DNS inverso + directo cacheado 24h) para evitar suplantación de `User-Agent`.
- **Exclusiones personalizadas:**
  - **Lista Blanca de IPs y rangos CIDR** (IPv4 e IPv6) para oficinas, desarrolladores o webhooks externos.
  - **Rutas/URLs excluidas** evaluadas de forma segura sobre el path de la petición.
- **Resolución geográfica resiliente:**
  - Prioridad: Cabecera Cloudflare (0 ms) → Caché local en Transients (24h) → APIs HTTPS (`country.is`, `ipwho.is`) con respaldo en `ip-api.com` y caché negativo ante fallos.
- **Pantalla de bloqueo 403 personalizable:**
  - Mensaje y color de fondo configurables con **vista previa en vivo**.
- **Registro de bloqueos y diagnóstico:**
  - Tabla `{$wpdb->prefix}geo_access_logs` con IP, país, URL solicitada, User-Agent y fecha.
  - Estadísticas de top países bloqueados, filtros por IP/país, paginación y exportación segura a **CSV**.
  - Limpieza automática diaria por cron según retención configurable (máximo 5.000 registros).
  - Herramienta para purgar caché geográfica y modo diagnóstico en tiempo real.

---

## Estructura del proyecto

```text
ipbloqueo/
├── geo-access-control.php     # Archivo principal, hooks, bloqueo y cron
├── uninstall.php              # Limpieza de tabla, opciones, transients y cron al desinstalar
├── README.md                  # Documentación del proyecto
├── admin/
│   ├── admin-actions.php      # Procesamiento temprano de POST (admin_init) y CSV
│   └── admin-settings.php     # Interfaz de administración (4 pestañas)
├── includes/
│   ├── countries.php          # Catálogo de países por continente (ES/EN)
│   └── geo-helpers.php        # Detección IP/CIDR, rDNS bots, Cloudflare y APIs Geo
└── assets/
    ├── css/
    │   └── style.css          # Estilos del panel de administración
    └── js/
        └── script.js          # Lógica de pestañas, búsqueda, presets y vista previa 403
```

---

## Instalación

1. Descarga o clona este repositorio dentro de `wp-content/plugins/ipbloqueo/` (o sube el `.zip` desde **Plugins → Añadir nuevo → Subir plugin**).
2. Activa **IP Access Control** desde el menú **Plugins** de WordPress.
3. Ve a **Ajustes → IP Access Control** para configurar tus reglas.

---

## Desinstalación

El archivo `uninstall.php` se ejecuta automáticamente cuando **desactivas y borras** el plugin desde el panel de **Plugins** de WordPress (no al solo desactivarlo). Al eliminarlo, remueve:

- La tabla `{$wpdb->prefix}geo_access_logs`
- Las opciones `gac_settings`, `gac_last_check_debug` y `gac_db_version`
- Los transients `gac_geo_*` y `gac_bot_dns_*`
- El evento programado `gac_daily_cleanup_logs`

*(Compatible con instalaciones estándar y WordPress Multisite).*

---

## Notas importantes

- **Caché de página completa:** Si usas caché estática (WP Rocket, LiteSpeed, Nginx FastCGI o Cloudflare APO), las páginas cacheadas pueden servirse antes de que PHP ejecute el filtro. Configura segmentación por país o excluye las rutas necesarias en tu sistema de caché.
- **Modo Diagnóstico:** Actívalo solo durante pruebas para evitar escrituras frecuentes en base de datos en sitios con alto tráfico.

---

## Historial de cambios

### `2.3.0`
- Añadida protección anti-spoofing de IP (validación de rangos de Cloudflare y opción explícita para proxies).
- Añadida verificación rDNS para rastreadores de buscadores.
- Añadida lista blanca de IPs/CIDR (IPv4/IPv6) y exclusión de rutas/URLs.
- Añadidas APIs HTTPS (`country.is`, `ipwho.is`) con respaldo y caché negativo.
- Movida la exportación CSV y guardado de ajustes a `admin_init` (corrige error de cabeceras y añade protección contra CSV Formula Injection).
- Renovada la interfaz administrativa con encabezado de marca/versión/autor, 4 pestañas, vista previa 403 en vivo y búsqueda bilingüe insensible a tildes.
- Añadido `uninstall.php` compatible con Multisite.

### `2.2.0`
- Versión inicial base con selector de países por continente, Lista Blanca/Negra, logs y diagnóstico.
