/**
 * Scripts del panel de administración de IP Access Control
 */
document.addEventListener('DOMContentLoaded', function() {
    // Referencias generales y pestañas principales
    const mainTabs = document.querySelectorAll('.gac-main-tab');
    const tabPanels = document.querySelectorAll('.gac-tab-panel');
    const activeTabInput = document.getElementById('gac-active-tab-input');
    const saveBar = document.getElementById('gac-save-bar');

    // Referencias del selector de países
    const searchInput = document.getElementById('gac-country-search');
    const clearSearchBtn = document.getElementById('gac-clear-search');
    const countryCards = document.querySelectorAll('.gac-country-card');
    const tabButtons = document.querySelectorAll('.gac-tab-btn');
    const pillsContainer = document.getElementById('gac-selected-pills');
    const selectedCountEl = document.getElementById('gac-selected-count');
    const headerCountriesKpi = document.getElementById('gac-header-countries-kpi');
    const headerModeKpi = document.getElementById('gac-header-mode-kpi');
    const noResultsEl = document.getElementById('gac-no-results');
    const presetButtons = document.querySelectorAll('.gac-preset-btn');
    const modeRadios = document.querySelectorAll('input[name="gac_mode"]');
    const modeCards = document.querySelectorAll('.gac-mode-card');
    const modeIndicator = document.getElementById('gac-mode-indicator');
    const modeDesc = document.getElementById('gac-mode-desc');
    const whitelistWarning = document.getElementById('gac-whitelist-warning');

    // Referencias de vista previa 403
    const blockMessageInput = document.getElementById('gac_block_message');
    const blockPreviewText = document.getElementById('gac-block-preview-text');
    const blockPreviewBox = document.getElementById('gac-block-preview');

    // Listas predefinidas (ISO codes)
    const PRESETS = {
        'latam': ['AR', 'BO', 'BR', 'CL', 'CO', 'CR', 'CU', 'DO', 'EC', 'SV', 'GT', 'HN', 'MX', 'NI', 'PA', 'PY', 'PE', 'PR', 'UY', 'VE'],
        'hispanos': ['AR', 'BO', 'CL', 'CO', 'CR', 'CU', 'DO', 'EC', 'SV', 'ES', 'GT', 'HN', 'MX', 'NI', 'PA', 'PY', 'PE', 'PR', 'UY', 'VE', 'GQ'],
        'north_america': ['US', 'CA', 'MX'],
        'eu': ['AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE', 'GR', 'HU', 'IE', 'IT', 'LV', 'LT', 'LU', 'MT', 'NL', 'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE']
    };

    let activeContinent = 'all';

    /**
     * Normaliza texto quitando tildes/diacríticos para búsqueda insensible a acentos.
     */
    function normalizeText(str) {
        return (str || '')
            .toLowerCase()
            .normalize('NFD')
            .replace(/[\u0300-\u036f]/g, '')
            .trim();
    }

    // Cachear mapa código -> { card, checkbox, continent, flag, name, searchText }
    const countryMap = new Map();
    countryCards.forEach(card => {
        const code = card.getAttribute('data-code');
        const checkbox = card.querySelector('.gac-country-checkbox');
        const continent = card.getAttribute('data-continent');
        const flagEl = card.querySelector('.gac-card-flag');
        const nameEl = card.querySelector('.gac-card-name');
        const aliases = card.getAttribute('data-aliases') || '';

        if (code && checkbox) {
            countryMap.set(code, {
                code: code,
                card: card,
                checkbox: checkbox,
                continent: continent,
                flag: flagEl ? flagEl.textContent : '',
                name: nameEl ? nameEl.textContent : code,
                searchText: normalizeText(aliases + ' ' + code)
            });
        }
    });

    /**
     * Cambia entre las pestañas principales del panel admin.
     */
    function switchMainTab(targetTab) {
        mainTabs.forEach(btn => {
            btn.classList.toggle('is-active', btn.getAttribute('data-main-tab') === targetTab);
        });
        tabPanels.forEach(panel => {
            panel.classList.toggle('is-active', panel.getAttribute('data-tab-panel') === targetTab);
        });

        if (activeTabInput && targetTab !== 'logs') {
            activeTabInput.value = targetTab;
        }
        if (saveBar) {
            saveBar.style.display = targetTab === 'logs' ? 'none' : 'flex';
        }
    }

    mainTabs.forEach(btn => {
        btn.addEventListener('click', function() {
            const tab = btn.getAttribute('data-main-tab');
            if (tab) {
                switchMainTab(tab);
            }
        });
    });

    /**
     * Actualiza la advertencia de lista blanca vacía.
     */
    function updateWhitelistWarning(selectedCount) {
        if (!whitelistWarning) return;
        const checkedMode = document.querySelector('input[name="gac_mode"]:checked');
        const isWhitelist = checkedMode && checkedMode.value === 'whitelist';
        whitelistWarning.style.display = (isWhitelist && selectedCount === 0) ? 'block' : 'none';
    }

    /**
     * Actualiza píldoras, contadores y KPIs.
     */
    function updateSelectedUI() {
        if (!pillsContainer) return;

        let count = 0;
        const continentCounts = {};
        const selectedItems = [];

        countryMap.forEach(item => {
            if (item.checkbox.checked) {
                count++;
                continentCounts[item.continent] = (continentCounts[item.continent] || 0) + 1;
                selectedItems.push(item);
            }
        });

        if (selectedCountEl) {
            selectedCountEl.textContent = count;
        }
        if (headerCountriesKpi) {
            headerCountriesKpi.textContent = count;
        }

        const tabAllBadge = document.getElementById('tab-count-all');
        if (tabAllBadge) {
            tabAllBadge.textContent = count;
        }

        document.querySelectorAll('[data-tab-continent]').forEach(badge => {
            const contName = badge.getAttribute('data-tab-continent');
            badge.textContent = continentCounts[contName] || 0;
        });

        updateWhitelistWarning(count);

        // Renderizar pills de forma segura con createElement/textContent
        pillsContainer.textContent = '';
        if (count === 0) {
            const emptySpan = document.createElement('span');
            emptySpan.className = 'gac-pill-empty';
            emptySpan.textContent = 'Ningún país seleccionado actualmente.';
            pillsContainer.appendChild(emptySpan);
            return;
        }

        const fragment = document.createDocumentFragment();
        selectedItems.forEach(item => {
            const pill = document.createElement('span');
            pill.className = 'gac-pill';

            const flagSpan = document.createElement('span');
            flagSpan.className = 'gac-pill-flag';
            flagSpan.textContent = item.flag;

            const nameSpan = document.createElement('span');
            nameSpan.className = 'gac-pill-name';
            nameSpan.textContent = item.name;

            const removeBtn = document.createElement('button');
            removeBtn.type = 'button';
            removeBtn.className = 'gac-pill-remove';
            removeBtn.setAttribute('data-code', item.code);
            removeBtn.title = 'Quitar';
            removeBtn.textContent = '×';

            pill.appendChild(flagSpan);
            pill.appendChild(nameSpan);
            pill.appendChild(removeBtn);
            fragment.appendChild(pill);
        });
        pillsContainer.appendChild(fragment);
    }

    /**
     * Filtra las tarjetas según la pestaña activa y el texto de búsqueda normalizado.
     */
    function filterCards() {
        const query = searchInput ? normalizeText(searchInput.value) : '';
        let visibleCount = 0;

        countryMap.forEach(item => {
            const matchesContinent = (activeContinent === 'all' || item.continent === activeContinent);
            const matchesSearch = (!query || item.searchText.indexOf(query) !== -1);

            if (matchesContinent && matchesSearch) {
                item.card.style.display = 'flex';
                visibleCount++;
            } else {
                item.card.style.display = 'none';
            }
        });

        if (noResultsEl) {
            noResultsEl.style.display = visibleCount === 0 ? 'block' : 'none';
        }
        if (clearSearchBtn) {
            clearSearchBtn.style.display = query.length > 0 ? 'block' : 'none';
        }
    }

    // Cambio en cualquier checkbox de país
    countryMap.forEach(item => {
        item.checkbox.addEventListener('change', function() {
            item.card.classList.toggle('is-selected', item.checkbox.checked);
            updateSelectedUI();
        });
    });

    // Clic en la × de una píldora seleccionada
    if (pillsContainer) {
        pillsContainer.addEventListener('click', function(e) {
            const btn = e.target.closest('.gac-pill-remove');
            if (!btn) return;
            const code = btn.getAttribute('data-code');
            const item = countryMap.get(code);
            if (item) {
                item.checkbox.checked = false;
                item.card.classList.remove('is-selected');
                updateSelectedUI();
            }
        });
    }

    // Pestañas de Continente
    tabButtons.forEach(btn => {
        btn.addEventListener('click', function() {
            tabButtons.forEach(b => b.classList.remove('active'));
            btn.classList.add('active');
            activeContinent = btn.getAttribute('data-continent') || 'all';
            filterCards();
        });
    });

    // Búsqueda en tiempo real
    if (searchInput) {
        searchInput.addEventListener('input', filterCards);
    }

    if (clearSearchBtn) {
        clearSearchBtn.addEventListener('click', function() {
            if (searchInput) {
                searchInput.value = '';
                searchInput.focus();
                filterCards();
            }
        });
    }

    // Presets y Acciones Rápidas
    presetButtons.forEach(btn => {
        btn.addEventListener('click', function() {
            const preset = btn.getAttribute('data-preset');
            const action = btn.getAttribute('data-action');

            if (preset && PRESETS[preset]) {
                PRESETS[preset].forEach(code => {
                    const item = countryMap.get(code);
                    if (item) {
                        item.checkbox.checked = true;
                        item.card.classList.add('is-selected');
                    }
                });
            } else if (action === 'select_all') {
                countryMap.forEach(item => {
                    item.checkbox.checked = true;
                    item.card.classList.add('is-selected');
                });
            } else if (action === 'clear_all') {
                countryMap.forEach(item => {
                    item.checkbox.checked = false;
                    item.card.classList.remove('is-selected');
                });
            } else if (action === 'invert') {
                countryMap.forEach(item => {
                    item.checkbox.checked = !item.checkbox.checked;
                    item.card.classList.toggle('is-selected', item.checkbox.checked);
                });
            }

            updateSelectedUI();
        });
    });

    // Sincronización del modo Lista Blanca / Lista Negra
    modeRadios.forEach(radio => {
        radio.addEventListener('change', function() {
            if (!this.checked) return;

            modeCards.forEach(card => {
                const r = card.querySelector('input[type="radio"]');
                card.classList.toggle('is-selected', r && r.checked);
            });

            if (this.value === 'whitelist') {
                if (modeIndicator) {
                    modeIndicator.className = 'gac-badge gac-badge-whitelist';
                    modeIndicator.textContent = '🛡️ LISTA BLANCA (Solo permitidos)';
                }
                if (modeDesc) {
                    modeDesc.innerHTML = 'En Lista Blanca, <strong>solo</strong> los países seleccionados tendrán acceso al sitio. El resto del mundo verá la pantalla de bloqueo.';
                }
                if (headerModeKpi) {
                    headerModeKpi.className = 'gac-kpi-value gac-kpi-mode-whitelist';
                    headerModeKpi.textContent = 'Lista Blanca';
                }
            } else {
                if (modeIndicator) {
                    modeIndicator.className = 'gac-badge gac-badge-blacklist';
                    modeIndicator.textContent = '🚫 LISTA NEGRA (Bloqueados)';
                }
                if (modeDesc) {
                    modeDesc.innerHTML = 'En Lista Negra, los visitantes de los países seleccionados serán <strong>bloqueados</strong>. El resto del mundo podrá acceder con normalidad.';
                }
                if (headerModeKpi) {
                    headerModeKpi.className = 'gac-kpi-value gac-kpi-mode-blacklist';
                    headerModeKpi.textContent = 'Lista Negra';
                }
            }

            const checkedCount = document.querySelectorAll('.gac-country-checkbox:checked').length;
            updateWhitelistWarning(checkedCount);
        });
    });

    // Vista previa en vivo de pantalla 403
    if (blockMessageInput && blockPreviewText) {
        blockMessageInput.addEventListener('input', function() {
            blockPreviewText.textContent = this.value.trim() || '403: Acceso Denegado';
        });
    }

    // Inicializar selector de color de WordPress con callback de vista previa
    if (typeof jQuery !== 'undefined' && typeof jQuery.fn.wpColorPicker !== 'undefined') {
        jQuery('.gac-color-picker').wpColorPicker({
            change: function(event, ui) {
                if (blockPreviewBox && ui && ui.color) {
                    blockPreviewBox.style.backgroundColor = ui.color.toString();
                }
            },
            clear: function() {
                if (blockPreviewBox) {
                    blockPreviewBox.style.backgroundColor = '#f87171';
                }
            }
        });
    }

    // Inicializar estado de UI
    updateSelectedUI();
});
