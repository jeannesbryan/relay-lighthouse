/* =========================================
   TERMINAL UI FRAMEWORK - JS CORE
   -----------------------------------------
   Dependency-free, progressive enhancement.
   ========================================= */

(function (window, document) {
    'use strict';

    const SELECTORS = {
        dropdownMenu: '.t-dropdown-menu',
        modal: '.t-modal',
        toastContainer: '.t-toast-container',
        sidebarLinks: '.t-sidebar a'
    };

    const THEMES = ['green', 'amber', 'cyan', 'red'];
    const FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

    function qs(selector, scope = document) {
        return scope.querySelector(selector);
    }

    function qsa(selector, scope = document) {
        return Array.from(scope.querySelectorAll(selector));
    }

    function byId(id) {
        return document.getElementById(id);
    }

    function setText(el, value) {
        if (el) el.textContent = value == null ? '' : String(value);
    }

    function createEl(tag, className, text) {
        const el = document.createElement(tag);
        if (className) el.className = className;
        if (text != null) el.textContent = text;
        return el;
    }

    function prefersReducedMotion() {
        return window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    }

    function safeTheme(name) {
        return THEMES.includes(name) ? name : 'green';
    }

    function safeHref(href) {
        if (href == null) return '#';
        const trimmed = String(href).trim();
        if (!trimmed) return '#';
        if (trimmed.charAt(0) === '#' || trimmed.charAt(0) === '/' || trimmed.indexOf('./') === 0 || trimmed.indexOf('../') === 0) {
            return trimmed;
        }
        try {
            const url = new URL(trimmed, window.location.href);
            if (url.protocol === 'http:' || url.protocol === 'https:') return trimmed;
        } catch (e) {}
        return '#';
    }

    function focusableIn(root) {
        if (!root) return [];
        return qsa(FOCUSABLE, root).filter(function (el) {
            return !el.hasAttribute('disabled') && el.getAttribute('aria-hidden') !== 'true' && (el.offsetParent !== null || el === document.activeElement || el.getClientRects().length > 0);
        });
    }

    function trapFocus(event, root) {
        if (event.key !== 'Tab' || !root) return;
        const items = focusableIn(root);
        if (!items.length) {
            event.preventDefault();
            return;
        }
        const first = items[0];
        const last = items[items.length - 1];
        if (event.shiftKey && document.activeElement === first) {
            event.preventDefault();
            last.focus();
        } else if (!event.shiftKey && document.activeElement === last) {
            event.preventDefault();
            first.focus();
        }
    }

    function restoreFocus(node) {
        if (node && typeof node.focus === 'function') {
            try { node.focus(); } catch (e) {}
        }
    }

    const overlayMemory = {
        modal: null,
        lightbox: null,
        palette: null
    };

    const Terminal = {
        version: '10.1.0',

        init: function () {
            if (Terminal.__ready) return;
            Terminal.__ready = true;
            Terminal.splash.close();
            Terminal.bindDataAPI();
            Terminal.bindSidebarActive();
            Terminal.bindA11y();
            Terminal.bindFileInputs();
            Terminal.navbarPriority();
            Terminal.theme.load();
        },

        bindDataAPI: function () {
            if (Terminal.__dataAPI) return;
            Terminal.__dataAPI = true;

            document.addEventListener('click', function (event) {
                const target = event.target;
                if (!target || !target.closest) return;

                const modalOpen = target.closest('[data-t-modal-open]');
                if (modalOpen) {
                    event.preventDefault();
                    Terminal.modal.open(modalOpen.getAttribute('data-t-modal-open'));
                    return;
                }

                const modalClose = target.closest('[data-t-modal-close]');
                if (modalClose) {
                    event.preventDefault();
                    const id = modalClose.getAttribute('data-t-modal-close');
                    if (id) Terminal.modal.close(id);
                    else {
                        const modal = target.closest('.t-modal');
                        if (modal) Terminal.modal.close(modal.id);
                    }
                    return;
                }

                const tab = target.closest('[data-t-tab]');
                if (tab) {
                    event.preventDefault();
                    Terminal.tab(tab, tab.getAttribute('data-t-tab'));
                    return;
                }

                const accordion = target.closest('[data-t-accordion]');
                if (accordion) {
                    event.preventDefault();
                    Terminal.accordion(accordion);
                    return;
                }

                const dropdown = target.closest('[data-t-dropdown]');
                if (dropdown) {
                    event.preventDefault();
                    Terminal.dropdown(dropdown);
                    return;
                }

                const navbar = target.closest('[data-t-navbar-toggle]');
                if (navbar) {
                    event.preventDefault();
                    Terminal.navbarToggle(navbar.getAttribute('data-t-navbar-toggle'), navbar);
                    return;
                }

                const copy = target.closest('[data-t-copy]');
                if (copy) {
                    event.preventDefault();
                    Terminal.copy(copy.getAttribute('data-t-copy'), copy);
                    return;
                }

                const theme = target.closest('[data-t-theme]');
                if (theme) {
                    event.preventDefault();
                    Terminal.theme.set(theme.getAttribute('data-t-theme'));
                    return;
                }

                const lightbox = target.closest('[data-t-lightbox]');
                if (lightbox) {
                    event.preventDefault();
                    Terminal.lightbox.open(
                        lightbox.getAttribute('data-t-lightbox') || lightbox.getAttribute('src') || lightbox.getAttribute('href'),
                        lightbox
                    );
                    return;
                }

                const folder = target.closest('.t-tree-folder');
                if (folder) {
                    if (!folder.hasAttribute('onclick')) {
                        event.preventDefault();
                        Terminal.treeToggle(folder);
                    }
                    return;
                }

                const spoiler = target.closest('.t-spoiler');
                if (spoiler) {
                    Terminal.spoiler.toggle(spoiler);
                    return;
                }

                if (target.classList.contains('t-modal')) {
                    Terminal.modal.close(target.id);
                    return;
                }

                if (!target.closest('[data-t-dropdown], .t-dropdown-btn, .t-dropdown')) {
                    Terminal.dropdown.closeAll();
                }
            });

            document.addEventListener('keydown', function (event) {
                if (event.key === 'Escape') {
                    qsa('.t-modal.is-open').forEach(function (modal) {
                        Terminal.modal.close(modal.id);
                    });
                    Terminal.dropdown.closeAll();
                    Terminal.commandPalette.close();
                    Terminal.lightbox.close();
                }

                const openModal = qs('.t-modal.is-open');
                if (openModal) trapFocus(event, openModal);

                const lightboxBox = byId('t-lightbox-container');
                if (lightboxBox && lightboxBox.classList.contains('active')) trapFocus(event, lightboxBox);

                const palette = byId('t-command-palette');
                if (palette && palette.classList.contains('is-open')) {
                    trapFocus(event, palette);
                    Terminal.commandPalette.onKey(event);
                }

                const tab = event.target && event.target.closest ? event.target.closest('[data-t-tab], .t-tab-btn') : null;
                if (tab && (event.key === 'ArrowRight' || event.key === 'ArrowLeft' || event.key === 'Home' || event.key === 'End')) {
                    Terminal.tabKey(tab, event);
                }

                const folder = event.target && event.target.closest ? event.target.closest('.t-tree-folder') : null;
                if (folder && (event.key === 'Enter' || event.key === ' ')) {
                    event.preventDefault();
                    Terminal.treeToggle(folder);
                }

                const spoiler = event.target && event.target.classList && event.target.classList.contains('t-spoiler') ? event.target : null;
                if (spoiler && (event.key === 'Enter' || event.key === ' ')) {
                    event.preventDefault();
                    Terminal.spoiler.toggle(spoiler);
                }

                const isMac = /Mac|iPhone|iPad/.test(navigator.platform || '') || (navigator.userAgentData && navigator.userAgentData.platform === 'macOS');
                const modPressed = isMac ? event.metaKey : event.ctrlKey;
                if (modPressed && event.key.toLowerCase() === 'k') {
                    event.preventDefault();
                    Terminal.commandPalette.toggle();
                }
            });
        },

        bindSidebarActive: function () {
            qsa(SELECTORS.sidebarLinks).forEach(link => {
                link.addEventListener('click', function () {
                    qsa(SELECTORS.sidebarLinks).forEach(item => item.classList.remove('active'));
                    this.classList.add('active');
                });
            });
        },

        bindA11y: function () {
            qsa('[data-t-accordion]').forEach(function (btn) {
                const content = btn.nextElementSibling;
                const open = content && content.classList.contains('t-accordion-content') && content.classList.contains('active');
                btn.setAttribute('aria-expanded', open ? 'true' : 'false');
            });

            qsa('[data-t-dropdown]').forEach(function (btn) {
                const menu = btn.nextElementSibling;
                btn.setAttribute('aria-haspopup', 'true');
                btn.setAttribute('aria-expanded', menu && menu.classList.contains('show') ? 'true' : 'false');
            });

            qsa('[data-t-navbar-toggle]').forEach(function (btn) {
                const id = btn.getAttribute('data-t-navbar-toggle');
                const menu = id ? byId(id) : null;
                btn.setAttribute('aria-controls', id || '');
                btn.setAttribute('aria-expanded', menu && menu.classList.contains('show') ? 'true' : 'false');
            });

            qsa('.t-tabs-wrapper').forEach(function (wrapper) {
                const header = qs('.t-tabs-header', wrapper);
                if (header) header.setAttribute('role', 'tablist');
                qsa('[data-t-tab], .t-tab-btn', wrapper).forEach(function (btn) {
                    const selected = btn.classList.contains('active');
                    const targetId = btn.getAttribute('data-t-tab');
                    btn.setAttribute('role', 'tab');
                    btn.setAttribute('aria-selected', selected ? 'true' : 'false');
                    if (targetId) btn.setAttribute('aria-controls', targetId);
                    btn.tabIndex = selected ? 0 : -1;
                });
                qsa('.t-tab-content', wrapper).forEach(function (panel) {
                    panel.setAttribute('role', 'tabpanel');
                    if (!panel.hasAttribute('tabindex')) panel.setAttribute('tabindex', '0');
                });
            });

            qsa('.t-progress-bg').forEach(function (bg) {
                const bar = qs('.t-progress-bar', bg);
                bg.setAttribute('role', 'progressbar');
                bg.setAttribute('aria-valuemin', '0');
                bg.setAttribute('aria-valuemax', '100');
                let value = 0;
                if (bar) {
                    const text = (bar.textContent || '').replace('%', '').trim();
                    const parsed = parseFloat(text);
                    if (!isNaN(parsed)) value = parsed;
                    else if (bar.classList.contains('w-50')) value = 50;
                    else if (bar.classList.contains('w-25')) value = 25;
                    else if (bar.classList.contains('w-75')) value = 75;
                    else if (bar.classList.contains('w-100')) value = 100;
                }
                bg.setAttribute('aria-valuenow', String(value));
            });

            qsa('.t-tree-folder').forEach(function (folder) {
                if (!folder.hasAttribute('tabindex')) folder.setAttribute('tabindex', '0');
                folder.setAttribute('role', 'button');
                folder.setAttribute('aria-expanded', folder.classList.contains('open') ? 'true' : 'false');
            });

            qsa('[data-tooltip]').forEach(function (el) {
                if (!el.hasAttribute('tabindex') && !el.matches('a, button, input, select, textarea')) {
                    el.setAttribute('tabindex', '0');
                }
            });

            qsa('.t-spoiler').forEach(function (el) {
                if (!el.hasAttribute('tabindex')) el.setAttribute('tabindex', '0');
                el.setAttribute('role', 'button');
                el.setAttribute('aria-pressed', el.classList.contains('is-revealed') ? 'true' : 'false');
            });

            qsa('.t-modal').forEach(function (modal) {
                if (!modal.hasAttribute('role')) modal.setAttribute('role', 'dialog');
                modal.setAttribute('aria-modal', 'true');
            });
        },

        bindFileInputs: function () {
            qsa('[data-t-file]').forEach(function (input) {
                Terminal.fileInput(input.id, input.getAttribute('data-t-file'));
            });
        },

        modal: {
            open: function (modalId) {
                const modal = byId(modalId);
                if (!modal) return;
                overlayMemory.modal = document.activeElement;
                modal.classList.add('is-open');
                modal.setAttribute('role', modal.getAttribute('role') || 'dialog');
                modal.setAttribute('aria-modal', 'true');
                modal.removeAttribute('aria-hidden');

                const focusTarget = qs(FOCUSABLE, modal);
                if (focusTarget) setTimeout(() => focusTarget.focus(), 10);
            },
            close: function (modalId) {
                const modal = modalId ? byId(modalId) : qs('.t-modal.is-open');
                if (!modal) return;
                modal.classList.remove('is-open');
                restoreFocus(overlayMemory.modal);
                overlayMemory.modal = null;
            }
        },

        tab: function (btnElement, targetId) {
            const wrapper = btnElement.closest('.t-tabs-wrapper');
            if (!wrapper) return;

            qsa('.t-tab-btn, [data-t-tab]', wrapper).forEach(btn => {
                btn.classList.remove('active');
                btn.setAttribute('aria-selected', 'false');
                btn.tabIndex = -1;
            });
            qsa('.t-tab-content', wrapper).forEach(content => content.classList.remove('active'));

            btnElement.classList.add('active');
            btnElement.setAttribute('aria-selected', 'true');
            btnElement.tabIndex = 0;

            const target = byId(targetId);
            if (target) target.classList.add('active');
        },

        tabKey: function (btnElement, event) {
            const wrapper = btnElement.closest('.t-tabs-wrapper');
            if (!wrapper) return;
            const tabs = qsa('[data-t-tab], .t-tab-btn', wrapper);
            const index = tabs.indexOf(btnElement);
            if (index < 0) return;
            event.preventDefault();
            let next = index;
            if (event.key === 'ArrowRight') next = (index + 1) % tabs.length;
            if (event.key === 'ArrowLeft') next = (index - 1 + tabs.length) % tabs.length;
            if (event.key === 'Home') next = 0;
            if (event.key === 'End') next = tabs.length - 1;
            const target = tabs[next];
            Terminal.tab(target, target.getAttribute('data-t-tab'));
            target.focus();
        },

        toast: function (message, type = 'normal', duration = 3000) {
            let container = qs(SELECTORS.toastContainer);
            if (!container) {
                container = createEl('div', 't-toast-container');
                container.setAttribute('aria-live', 'polite');
                container.setAttribute('aria-atomic', 'true');
                document.body.appendChild(container);
            }

            const typeClass = ['danger', 'warning', 'info'].includes(type) ? ` ${type}` : '';
            const toast = createEl('div', `t-toast${typeClass}`);
            setText(toast, `> ${message}`);
            container.appendChild(toast);

            window.setTimeout(() => {
                toast.style.transform = 'translateX(100%)';
                toast.style.opacity = '0';
                window.setTimeout(() => toast.remove(), 300);
            }, duration);
        },

        accordion: function (btnElement) {
            btnElement.classList.toggle('active');
            const content = btnElement.nextElementSibling;
            if (content && content.classList.contains('t-accordion-content')) {
                const open = !content.classList.contains('active');
                content.classList.toggle('active', open);
                btnElement.setAttribute('aria-expanded', open ? 'true' : 'false');
                const previousTransition = content.style.transition;
                content.style.transition = 'none';
                if (open) {
                    // Padding ikut transisi, jadi ukur setelah padding terbuka
                    // dipaksa. Kalau tidak, panel terbuka hanya setinggi satu baris.
                    content.style.padding = '15px';
                    content.style.maxHeight = 'none';
                    const height = content.scrollHeight;
                    content.style.maxHeight = '0px';
                    content.offsetHeight;
                    content.style.transition = previousTransition;
                    content.style.maxHeight = height + 'px';
                    content.style.padding = '';
                } else {
                    content.style.maxHeight = content.scrollHeight + 'px';
                    content.offsetHeight;
                    content.style.transition = previousTransition;
                    content.style.maxHeight = '0px';
                    content.style.padding = '';
                }
            }
        },

        toggleInputAction: function (inputId, btnElement) {
            const input = byId(inputId);
            if (!input) return;

            const isPassword = input.type === 'password';
            input.type = isPassword ? 'text' : 'password';
            setText(btnElement, isPassword ? '[ HIDE ]' : '[ SHOW ]');
            if (btnElement) btnElement.style.color = isPassword ? 'var(--t-green)' : 'var(--t-green-dim)';
        },

        dropdown: function (btnElement) {
            const menu = btnElement.nextElementSibling;
            if (!menu) return;

            qsa(SELECTORS.dropdownMenu).forEach(item => {
                if (item !== menu) item.classList.remove('show');
            });
            qsa('[data-t-dropdown]').forEach(function (btn) {
                if (btn !== btnElement) btn.setAttribute('aria-expanded', 'false');
            });
            const open = menu.classList.toggle('show');
            btnElement.setAttribute('aria-expanded', open ? 'true' : 'false');
        },

        treeToggle: function (folderElement) {
            folderElement.classList.toggle('open');
            const childUl = folderElement.nextElementSibling;
            if (childUl && childUl.tagName === 'UL') childUl.classList.toggle('active');
            folderElement.setAttribute('aria-expanded', folderElement.classList.contains('open') ? 'true' : 'false');
        },

        spoiler: {
            toggle: function (el) {
                if (!el) return;
                const revealed = el.classList.toggle('is-revealed');
                el.setAttribute('aria-pressed', revealed ? 'true' : 'false');
            }
        },

        typewrite: function (elementId, text, speed = 30, callback = null) {
            const el = byId(elementId);
            if (!el) return;

            if (el.__tTypeTimer) window.clearTimeout(el.__tTypeTimer);
            el.textContent = '';
            const source = text == null ? '' : String(text);
            let i = 0;
            const cursor = createEl('span', 't-typewriter-cursor');

            function type() {
                if (i < source.length) {
                    el.appendChild(document.createTextNode(source.charAt(i)));
                    i++;
                    el.appendChild(cursor);
                    el.__tTypeTimer = window.setTimeout(type, speed);
                } else {
                    if (cursor.parentNode) cursor.parentNode.removeChild(cursor);
                    el.__tTypeTimer = 0;
                    if (callback) callback();
                }
            }

            type();
        },

        splash: {
            show: function (customText = null) {
                const splashEl = qs('.t-splash');
                if (!splashEl) return;

                if (customText) {
                    const textEl = byId('splash-text');
                    if (textEl) {
                        textEl.textContent = customText;
                        const dots = createEl('span', 't-loading-dots');
                        textEl.appendChild(dots);
                    }
                }
                splashEl.classList.remove('hidden');
                splashEl.removeAttribute('aria-hidden');
                splashEl.inert = false;
            },
            close: function (customDelay = 900) {
                const splashEl = qs('.t-splash');
                if (!splashEl) return;

                const delay = prefersReducedMotion() ? 0 : customDelay;
                window.setTimeout(() => {
                    splashEl.classList.add('hidden');
                    splashEl.setAttribute('aria-hidden', 'true');
                    splashEl.inert = true;
                }, delay);
            }
        },

        lightbox: {
            open: function (imgSrc, trigger) {
                if (!imgSrc) return;

                let box = byId('t-lightbox-container');
                if (!box) {
                    box = createEl('div', 't-lightbox');
                    box.id = 't-lightbox-container';
                    box.setAttribute('role', 'dialog');
                    box.setAttribute('aria-modal', 'true');
                    box.setAttribute('aria-label', 'Image preview');

                    const close = createEl('button', 't-lightbox-close', '[ X ]');
                    close.type = 'button';
                    close.setAttribute('aria-label', 'Close preview');
                    close.addEventListener('click', Terminal.lightbox.close);

                    const img = document.createElement('img');
                    img.id = 't-lightbox-img';
                    img.alt = 'Lightbox preview';

                    box.addEventListener('click', function (e) {
                        if (e.target === box) Terminal.lightbox.close();
                    });

                    box.appendChild(close);
                    box.appendChild(img);
                    document.body.appendChild(box);
                }

                overlayMemory.lightbox = trigger || document.activeElement;
                byId('t-lightbox-img').src = imgSrc;
                box.classList.add('active');
                const closeBtn = qs('.t-lightbox-close', box);
                if (closeBtn) setTimeout(() => closeBtn.focus(), 10);
            },
            close: function () {
                const box = byId('t-lightbox-container');
                if (box) box.classList.remove('active');
                restoreFocus(overlayMemory.lightbox);
                overlayMemory.lightbox = null;
            }
        },

        fileInput: function (inputId, labelId) {
            const input = byId(inputId);
            const label = byId(labelId);
            if (!input || !label) return;

            function apply() {
                let fileName = input.files && input.files[0] ? input.files[0].name : '[ NO_MEDIA ]';
                if (fileName.length > 28) fileName = fileName.substring(0, 25) + '...';
                label.textContent = '> ' + fileName;
            }

            if (!input.__tFileBound) {
                input.__tFileBound = true;
                input.addEventListener('change', apply);
            }
            if (input.files && input.files[0]) apply();
        },

        navbarToggle: function (menuId, btnElement) {
            const menu = byId(menuId);
            if (!menu) return;
            const open = menu.classList.toggle('show');
            const btn = btnElement || qs('[data-t-navbar-toggle="' + menuId + '"]');
            if (btn) btn.setAttribute('aria-expanded', open ? 'true' : 'false');
        },

        // Priority+ overflow: pindahkan item navigasi yang tidak muat ke menu [ +N ].
        // Opt-in lewat class .t-nav-priority pada .t-navbar. Aman tanpa JS: CSS
        // membiarkan menu bisa digulir mendatar, jadi tidak ada item yang hilang.
        // Hanya anak langsung <a> yang ikut; tautan yang ditambah belakangan
        // terdeteksi MutationObserver.
        navbarPriority: function (root = document) {
            const navs = qsa('.t-navbar.t-nav-priority', root);

            navs.forEach(function (nav) {
                if (nav.__tNavPriority) return; // sudah dipasang
                nav.__tNavPriority = true;

                const menu = nav.querySelector('.t-nav-menu');
                if (!menu) return;

                let original = Array.prototype.slice.call(menu.querySelectorAll(':scope > a'));

                let more = nav.querySelector('.t-nav-more');
                if (!more) {
                    more = document.createElement('div');
                    more.className = 't-nav-more';
                    more.innerHTML = '<button type="button" class="t-nav-more-btn" aria-expanded="false" aria-haspopup="true"></button>' +
                                     '<div class="t-nav-more-list" role="menu"></div>';
                    nav.appendChild(more);
                }

                const btn = more.querySelector('.t-nav-more-btn');
                const list = more.querySelector('.t-nav-more-list');

                function closeMore() {
                    more.classList.remove('open');
                    btn.setAttribute('aria-expanded', 'false');
                }

                function refreshOriginal() {
                    const seen = [];
                    original.concat(
                        Array.prototype.slice.call(menu.querySelectorAll(':scope > a')),
                        Array.prototype.slice.call(list.querySelectorAll('a'))
                    ).forEach(function (item) {
                        if (seen.indexOf(item) === -1) seen.push(item);
                    });
                    original = seen;
                }

                btn.addEventListener('click', function (e) {
                    e.stopPropagation();
                    const open = more.classList.toggle('open');
                    btn.setAttribute('aria-expanded', open ? 'true' : 'false');
                });

                document.addEventListener('click', function (e) {
                    if (!more.contains(e.target)) closeMore();
                });

                document.addEventListener('keydown', function (e) {
                    if (e.key === 'Escape') closeMore();
                });

                // scrollWidth bisa berbohong kalau container memakai distribusi
                // flex yang salah (pernah kejadian: flex-end membuat item meluber
                // ke kiri sementara scrollWidth == clientWidth). Jadi ukur dua
                // cara: scrollWidth DAN jumlah lebar item + gap.
                function meluber() {
                    if (menu.scrollWidth > menu.clientWidth + 1) return true;
                    const kids = Array.prototype.slice.call(menu.children);
                    if (!kids.length) return false;
                    const gap = parseFloat(getComputedStyle(menu).columnGap) || 0;
                    const total = kids.reduce(function (sum, el) {
                        return sum + el.getBoundingClientRect().width;
                    }, 0) + gap * (kids.length - 1);
                    return total > menu.clientWidth + 1;
                }

                function layout() {
                    refreshOriginal();

                    // Di layar sempit menu sudah jadi collapse, biarkan CSS yang urus.
                    if (window.matchMedia('(max-width: 768px)').matches) {
                        original.forEach(item => menu.appendChild(item));
                        list.innerHTML = '';
                        more.classList.remove('is-visible');
                        closeMore();
                        return;
                    }

                    // Kembalikan semua item ke menu, lalu ukur dari nol.
                    original.forEach(item => menu.appendChild(item));
                    list.innerHTML = '';
                    more.classList.remove('is-visible');
                    closeMore();

                    // Masih muat semua: tidak perlu tombol.
                    if (!meluber()) return;

                    more.classList.add('is-visible');

                    let moved = 0;
                    // Pindahkan dari kanan ke kiri sampai muat.
                    while (meluber() && menu.children.length > 0) {
                        const last = menu.lastElementChild;
                        if (!last) break;
                        list.insertBefore(last, list.firstChild);
                        moved++;
                        if (moved > original.length) break; // pengaman
                    }

                    if (moved === 0) {
                        more.classList.remove('is-visible');
                        return;
                    }

                    btn.textContent = '[ +' + moved + ' ]';
                    btn.title = moved + ' item lainnya';
                }

                const schedule = (function () {
                    let raf = 0;
                    return function () {
                        if (raf) cancelAnimationFrame(raf);
                        raf = requestAnimationFrame(layout);
                    };
                })();

                layout();
                window.addEventListener('resize', schedule);

                if (document.fonts && document.fonts.ready) {
                    document.fonts.ready.then(schedule);
                }

                if (window.MutationObserver) {
                    const observer = new MutationObserver(schedule);
                    observer.observe(menu, { childList: true });
                }
            });
        },

        copy: async function (target, trigger = null) {
            let text = target || '';
            const node = byId(target);

            if (node) {
                text = node.innerText || node.textContent || '';
            }

            async function fallbackCopy() {
                const area = document.createElement('textarea');
                area.value = text;
                area.setAttribute('readonly', '');
                area.style.position = 'fixed';
                area.style.left = '-9999px';
                document.body.appendChild(area);
                area.select();
                let ok = false;
                try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
                area.remove();
                return ok;
            }

            try {
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    await navigator.clipboard.writeText(text);
                } else if (!(await fallbackCopy())) {
                    throw new Error('copy failed');
                }
                Terminal.toast('Copied to clipboard', 'normal');
                if (trigger) {
                    const old = trigger.textContent;
                    trigger.textContent = '[ COPIED ]';
                    window.setTimeout(() => { trigger.textContent = old; }, 1200);
                }
            } catch (err) {
                if (await fallbackCopy()) {
                    Terminal.toast('Copied to clipboard', 'normal');
                    return;
                }
                Terminal.toast('Clipboard permission denied', 'warning');
            }
        },

        theme: {
            set: function (themeName) {
                const safe = safeTheme(themeName);
                document.documentElement.setAttribute('data-terminal-theme', safe);
                try { localStorage.setItem('terminal-theme', safe); } catch (e) {}
                Terminal.toast(`Theme loaded: ${safe}`, 'normal');
            },
            load: function () {
                try {
                    const saved = localStorage.getItem('terminal-theme');
                    if (!saved) return;
                    const safe = safeTheme(saved);
                    document.documentElement.setAttribute('data-terminal-theme', safe);
                    if (safe !== saved) localStorage.setItem('terminal-theme', safe);
                } catch (e) {}
            }
        },

        commandPalette: {
            fill: function (list) {
                list.innerHTML = '';
                const commands = qsa('[data-t-command]').map(el => ({
                    label: el.getAttribute('data-t-command') || el.textContent.trim(),
                    href: safeHref(el.getAttribute('href') || '#')
                }));

                if (commands.length === 0) {
                    const li = createEl('li', 't-command-palette-empty', 'No commands registered');
                    list.appendChild(li);
                } else {
                    commands.forEach(cmd => {
                        const li = document.createElement('li');
                        const a = createEl('a', 't-command-palette-item', cmd.label);
                        a.href = cmd.href;
                        a.setAttribute('role', 'option');
                        li.appendChild(a);
                        list.appendChild(li);
                    });
                }
            },
            visibleItems: function () {
                return qsa('.t-command-palette-item').filter(function (item) {
                    return item.style.display !== 'none';
                });
            },
            highlight: function (index) {
                const items = Terminal.commandPalette.visibleItems();
                items.forEach(function (item, i) {
                    item.classList.toggle('active', i === index);
                    if (i === index) item.setAttribute('aria-selected', 'true');
                    else item.removeAttribute('aria-selected');
                });
                Terminal.commandPalette.index = index;
                if (items[index]) items[index].scrollIntoView({ block: 'nearest' });
            },
            onKey: function (event) {
                const items = Terminal.commandPalette.visibleItems();
                if (!items.length) return;
                if (event.key === 'ArrowDown') {
                    event.preventDefault();
                    const next = Terminal.commandPalette.index == null ? 0 : (Terminal.commandPalette.index + 1) % items.length;
                    Terminal.commandPalette.highlight(next);
                } else if (event.key === 'ArrowUp') {
                    event.preventDefault();
                    const next = Terminal.commandPalette.index == null ? items.length - 1 : (Terminal.commandPalette.index - 1 + items.length) % items.length;
                    Terminal.commandPalette.highlight(next);
                } else if (event.key === 'Enter') {
                    const current = items[Terminal.commandPalette.index || 0];
                    if (current && document.activeElement && document.activeElement.id === 't-command-palette-input') {
                        event.preventDefault();
                        current.click();
                    }
                }
            },
            open: function () {
                let palette = byId('t-command-palette');
                if (!palette) {
                    palette = createEl('div', 't-command-palette');
                    palette.id = 't-command-palette';
                    palette.setAttribute('role', 'dialog');
                    palette.setAttribute('aria-modal', 'true');
                    palette.setAttribute('aria-label', 'Command palette');
                    palette.innerHTML = [
                        '<div class="t-command-palette-box">',
                        '<div class="t-card-header">> COMMAND_PALETTE <span class="text-muted">CTRL/⌘ + K</span></div>',
                        '<div class="t-command">',
                        '<span class="t-command-prompt">$</span>',
                        '<input class="t-input" id="t-command-palette-input" placeholder="Filter commands..." autocomplete="off">',
                        '</div>',
                        '<ul class="t-command-palette-list" id="t-command-palette-list" role="listbox"></ul>',
                        '</div>'
                    ].join('');
                    document.body.appendChild(palette);

                    byId('t-command-palette-input').addEventListener('input', function () {
                        const q = this.value.toLowerCase();
                        qsa('.t-command-palette-item', byId('t-command-palette-list')).forEach(item => {
                            item.style.display = item.textContent.toLowerCase().includes(q) ? 'block' : 'none';
                        });
                        Terminal.commandPalette.highlight(0);
                    });

                    palette.addEventListener('click', function (e) {
                        if (e.target === palette) Terminal.commandPalette.close();
                    });
                }

                overlayMemory.palette = document.activeElement;
                Terminal.commandPalette.fill(byId('t-command-palette-list'));
                palette.classList.add('is-open');
                const input = byId('t-command-palette-input');
                if (input) {
                    input.value = '';
                    setTimeout(() => input.focus(), 10);
                }
                Terminal.commandPalette.highlight(0);
            },
            close: function () {
                const palette = byId('t-command-palette');
                if (palette) palette.classList.remove('is-open');
                restoreFocus(overlayMemory.palette);
                overlayMemory.palette = null;
            },
            toggle: function () {
                const palette = byId('t-command-palette');
                if (palette && palette.classList.contains('is-open')) Terminal.commandPalette.close();
                else Terminal.commandPalette.open();
            }
        }
    };

    Terminal.dropdown.closeAll = function () {
        qsa(SELECTORS.dropdownMenu).forEach(menu => menu.classList.remove('show'));
        qsa('[data-t-dropdown]').forEach(btn => btn.setAttribute('aria-expanded', 'false'));
    };

    window.Terminal = Terminal;

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', Terminal.init);
    } else {
        Terminal.init();
    }

})(window, document);
