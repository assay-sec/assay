// The shell of the dashboard (web-redesign S1): the 56 px top bar, the left navigation (220 px, a
// 56 px rail from 1100 to 1279 px, a drawer below 1100 px), the content column and the assistant
// column with its resize handle (the layout rules of web-ux, kept). It builds nodes only; the
// controller (dashboard.js) gives it the data and the callbacks. Every text goes in with
// textContent. The navigation items are buttons (the hash is set by the controller), so no `href`
// is ever assigned.
import { add, clear, h } from './dom.js';
import { icon, mark } from './icons.js';
import { t } from './i18n.js';
import {
  clampWidth, dragWidth, fitLayout, isDrawer, keyDelta, loadLayout, maxWidth, MINIMUMS, saveLayout,
} from './layout.js';
import {
  effectiveNavMode, itemsOf, loadNav, NAV_GROUPS, NAV_ITEMS, nextTheme, paletteKeyLabel, readTheme, runPickerLabel,
  saveNav, shortCommit, targetName, targetTitle, writeTheme,
} from './shell-model.js';

function storage() {
  try {
    return window.localStorage;
  } catch (e) {
    return null;
  }
}

function iconButton(name, label, cls) {
  const b = h('button', 'icon-btn ' + (cls || ''));
  b.type = 'button';
  b.title = label;
  b.setAttribute('aria-label', label);
  add(b, icon(name, { size: 18 }));
  return b;
}

// callbacks: { navigate(view), pickRun(id), openPalette(), openHelp() }
export function createShell(root, callbacks) {
  const ui = { root, navButtons: new Map(), badges: new Map(), pickers: [] };
  const layout = loadLayout(storage(), window.innerWidth);
  const navState = loadNav(storage());
  let theme = readTheme(storage());

  const shell = h('div', 'shell');
  ui.shell = shell;

  // ---- top bar ------------------------------------------------------------------------------
  const top = h('header', 'topbar');
  ui.menuButton = iconButton('menu', t('menu_open'), 'menu-btn');
  ui.menuButton.setAttribute('aria-expanded', 'false');
  ui.menuButton.addEventListener('click', () => toggleNav());
  const brand = h('button', 'brand');
  brand.type = 'button';
  brand.title = t('nav_overview');
  add(brand, mark(22), h('span', 'brand-name', t('brand')));
  brand.addEventListener('click', () => callbacks.navigate('overview'));
  ui.target = h('span', 'crumb-target');
  ui.commit = h('span', 'crumb-commit');
  const project = h('div', 'top-field top-project');
  add(project, h('span', 'top-field-label', t('topbar_project')), ui.target, ui.commit);
  const picker = makePicker('topbar-picker');
  picker.classList.add('picker-top');
  const runField = h('div', 'top-field top-run');
  add(runField, h('span', 'top-field-label', t('topbar_run')), picker);
  const paletteBtn = h('button', 'palette-btn');
  paletteBtn.type = 'button';
  paletteBtn.title = t('palette_button');
  paletteBtn.setAttribute('aria-label', t('palette_button'));
  add(paletteBtn, icon('search', { size: 16 }), h('span', 'palette-text', t('palette_short')),
    h('kbd', 'palette-key', paletteKeyLabel(navigator.platform)));
  paletteBtn.addEventListener('click', () => callbacks.openPalette());
  ui.themeButton = iconButton('sun', '', 'theme-btn');
  ui.themeButton.addEventListener('click', () => {
    theme = nextTheme(theme);
    writeTheme(storage(), theme);
    document.documentElement.setAttribute('data-theme', theme);
    paintTheme();
  });
  ui.chatButton = h('button', 'ask-btn chat-btn');
  ui.chatButton.type = 'button';
  ui.chatButton.title = t('open_assistant');
  ui.chatButton.setAttribute('aria-label', t('ask_assay'));
  add(ui.chatButton, icon('sparkle', { size: 16 }), h('span', 'ask-text', t('ask_assay')));
  ui.chatButton.addEventListener('click', () => toggleChat());
  add(top, ui.menuButton, brand, h('i', 'top-divider'), project, runField, h('div', 'spacer'),
    paletteBtn, ui.themeButton, ui.chatButton);

  function paintTheme() {
    clear(ui.themeButton);
    const label = t(theme === 'dark' ? 'theme_to_light' : 'theme_to_dark');
    ui.themeButton.title = label;
    ui.themeButton.setAttribute('aria-label', label);
    add(ui.themeButton, icon(theme === 'dark' ? 'sun' : 'moon', { size: 18 }));
  }

  function makePicker(id) {
    const wrap = h('label', 'picker');
    const select = h('select', 'picker-select');
    select.id = id;
    select.setAttribute('aria-label', t('picker_label'));
    select.addEventListener('change', () => callbacks.pickRun(select.value));
    add(wrap, select);
    ui.pickers.push(select);
    return wrap;
  }

  // ---- navigation ----------------------------------------------------------------------------
  const nav = h('nav', 'nav');
  nav.setAttribute('aria-label', t('nav_label'));
  ui.nav = nav;
  const drawerPicker = makePicker('drawer-picker');
  drawerPicker.classList.add('picker-drawer');
  const intro = h('div', 'nav-intro');
  add(intro, h('div', 'nav-intro-name', t('brand')), h('div', 'nav-intro-tag', t('brand_tagline')));
  const list = h('ul', 'nav-list');
  for (const group of NAV_GROUPS) {
    const head = h('li', 'nav-group', t(group.label));
    head.setAttribute('role', 'presentation');
    add(list, head);
    for (const item of itemsOf(group.id)) {
      const li = h('li');
      const b = h('button', 'nav-item');
      b.type = 'button';
      b.dataset.view = item.id;
      add(b, icon(item.icon, { size: 16 }), h('span', 'nav-label', t(item.label)));
      if (item.kinds || item.total) {
        const badge = h('span', 'nav-badge');
        ui.badges.set(item.id, badge);
        add(b, badge);
      }
      if (item.id === 'live') {
        const live = h('span', 'nav-live');
        live.hidden = true;
        add(live, h('i', 'nav-live-dot'), h('span', 'nav-live-n', '1'));
        ui.liveBadge = live;
        add(b, live);
      }
      b.setAttribute('aria-label', t(item.label));
      b.addEventListener('click', () => {
        closeNav();
        callbacks.navigate(item.id);
      });
      ui.navButtons.set(item.id, b);
      add(li, b);
      add(list, li);
    }
  }
  ui.collapseButton = h('button', 'nav-collapse');
  ui.collapseButton.type = 'button';
  ui.collapseButton.addEventListener('click', () => {
    navState.collapsed = !navState.collapsed;
    saveNav(storage(), navState);
    syncMode();
  });
  add(nav, intro, drawerPicker, list, ui.collapseButton);
  ui.scrim = h('div', 'scrim');
  ui.scrim.addEventListener('click', () => {
    closeNav();
    closeChatDrawer();
  });

  // ---- content and assistant ------------------------------------------------------------------
  const main = h('main', 'main');
  main.id = 'main';
  main.tabIndex = -1;
  ui.taskbar = h('div', 'taskbar');
  ui.status = h('div', 'status');
  ui.log = h('pre', 'log');
  ui.log.hidden = true;
  ui.view = h('div', 'view');
  add(main, ui.taskbar, ui.status, ui.log, ui.view);
  ui.main = main;
  ui.chatCol = h('aside', 'col-chat');
  const handle = makeHandle();
  add(shell, top, nav, main, handle, ui.chatCol, ui.scrim);
  add(root, shell);
  ui.layout = shell;

  // ---- assistant column and its handle (web-ux layout rules) ---------------------------------
  const drawerMode = () => isDrawer(window.innerWidth);
  const chatDrawer = () => true; // enterprise-ui: the assistant is a slide-over at every width
  const navWidth = () => (drawerMode() ? 0 : effectiveNavMode(window.innerWidth, navState) === 'rail' ? 56 : 220);

  function applyWidths() {
    shell.style.setProperty('--col-chat', layout.chat + 'px');
    ui.syncHandle();
  }

  function makeHandle() {
    const e = h('div', 'handle chat');
    e.setAttribute('role', 'separator');
    e.setAttribute('aria-orientation', 'vertical');
    e.setAttribute('aria-label', t('resize_chat'));
    e.tabIndex = 0;
    const other = () => (drawerMode() ? 0 : navWidth());
    ui.syncHandle = () => {
      const max = maxWidth('chat', other(), window.innerWidth);
      const now = Math.min(Math.max(layout.chat, MINIMUMS.chat), max);
      e.setAttribute('aria-valuemin', String(MINIMUMS.chat));
      e.setAttribute('aria-valuemax', String(max));
      e.setAttribute('aria-valuenow', String(now));
    };
    const set = (width) => {
      layout.chat = clampWidth('chat', width, other(), window.innerWidth);
      applyWidths();
    };
    const persist = () => {
      const store = storage();
      if (store) saveLayout(store, layout);
    };
    e.addEventListener('keydown', (ev) => {
      const delta = keyDelta('chat', ev.key);
      if (!delta) return;
      ev.preventDefault();
      set(layout.chat + delta);
      persist();
    });
    e.addEventListener('pointerdown', (ev) => {
      ev.preventDefault();
      e.classList.add('dragging');
      e.setPointerCapture(ev.pointerId);
    });
    e.addEventListener('pointermove', (ev) => {
      if (e.classList.contains('dragging')) set(dragWidth('chat', ev.clientX, window.innerWidth));
    });
    const end = () => {
      if (!e.classList.contains('dragging')) return;
      e.classList.remove('dragging');
      persist();
    };
    e.addEventListener('pointerup', end);
    e.addEventListener('pointercancel', end);
    return e;
  }

  function syncChat() {
    const collapsed = layout.collapsed && !chatDrawer();
    shell.classList.toggle('chat-collapsed', collapsed);
    const open = chatDrawer() ? shell.classList.contains('drawer-open') : !layout.collapsed;
    ui.chatButton.setAttribute('aria-expanded', open ? 'true' : 'false');
    ui.chatButton.classList.toggle('on', open);
  }

  function openChat() {
    if (chatDrawer()) {
      shell.classList.add('drawer-open');
      shell.classList.remove('nav-open');
    } else if (layout.collapsed) {
      layout.collapsed = false;
      const store = storage();
      if (store) saveLayout(store, layout);
    }
    syncChat();
    syncScrim();
  }

  function closeChatDrawer() {
    shell.classList.remove('drawer-open');
    syncChat();
    syncScrim();
  }

  function collapseChat() {
    if (chatDrawer()) {
      closeChatDrawer();
      return;
    }
    layout.collapsed = true;
    const store = storage();
    if (store) saveLayout(store, layout);
    syncChat();
  }

  function toggleChat() {
    const open = chatDrawer() ? shell.classList.contains('drawer-open') : !layout.collapsed;
    if (open) collapseChat();
    else openChat();
  }

  // ---- navigation drawer and rail --------------------------------------------------------------
  function syncScrim() {
    const on = shell.classList.contains('nav-open') || shell.classList.contains('drawer-open');
    ui.scrim.classList.toggle('on', on);
  }

  function openNav() {
    shell.classList.add('nav-open');
    shell.classList.remove('drawer-open');
    ui.menuButton.setAttribute('aria-expanded', 'true');
    syncScrim();
    syncChat();
    const first = nav.querySelector('select, button');
    if (first) first.focus();
  }

  function closeNav() {
    const was = shell.classList.contains('nav-open');
    shell.classList.remove('nav-open');
    ui.menuButton.setAttribute('aria-expanded', 'false');
    syncScrim();
    if (was && drawerMode() && document.activeElement && nav.contains(document.activeElement)) {
      ui.menuButton.focus();
    }
  }

  function toggleNav() {
    if (shell.classList.contains('nav-open')) closeNav();
    else openNav();
  }

  function syncMode() {
    const mode = effectiveNavMode(window.innerWidth, navState);
    shell.classList.remove('nav-full', 'nav-rail', 'nav-drawer');
    shell.classList.add('nav-' + mode);
    if (mode !== 'drawer') shell.classList.remove('nav-open');
    for (const item of NAV_ITEMS) {
      const b = ui.navButtons.get(item.id);
      b.title = mode === 'rail' ? b.getAttribute('aria-label') : '';
    }
    const collapseLabel = t(navState.collapsed ? 'nav_expand' : 'nav_collapse');
    ui.collapseButton.title = collapseLabel;
    ui.collapseButton.setAttribute('aria-label', collapseLabel);
    clear(ui.collapseButton);
    add(ui.collapseButton, icon(navState.collapsed ? 'chevron-right' : 'chevron-left', { size: 16 }),
      h('span', 'nav-label', collapseLabel));
    ui.menuButton.setAttribute('aria-expanded', shell.classList.contains('nav-open') ? 'true' : 'false');
    const fit = fitLayout(layout.runs, layout.chat, window.innerWidth);
    layout.chat = fit.chat;
    syncChat();
    applyWidths();
  }

  window.addEventListener('resize', () => {
    if (!drawerMode()) shell.classList.remove('nav-open');
    syncMode();
    syncScrim();
  });

  // ---- what the controller calls ----------------------------------------------------------------
  ui.setTarget = (path, commit) => {
    ui.target.textContent = targetName(path);
    ui.targetPath = path;
    ui.target.title = targetTitle(path, ui.pathsHidden);
    ui.commit.textContent = shortCommit(commit);
    ui.commit.hidden = !commit;
  };
  // While the wall is shown (often on a shared screen) the absolute path leaves the page's attributes.
  ui.hidePaths = (on) => {
    ui.pathsHidden = on === true;
    ui.target.title = targetTitle(ui.targetPath || '', ui.pathsHidden);
  };
  ui.setRuns = (runs, currentId) => {
    for (const select of ui.pickers) {
      clear(select);
      for (const run of runs) {
        const opt = h('option', null, runPickerLabel(run));
        opt.value = run.id;
        add(select, opt);
      }
      if (currentId) select.value = currentId;
      select.disabled = runs.length === 0;
    }
  };
  ui.setActive = (view) => {
    for (const [id, b] of ui.navButtons) {
      if (id === view) b.setAttribute('aria-current', 'page');
      else b.removeAttribute('aria-current');
    }
  };
  // The Live entry: a pulsing dot and the number of runs in progress while one runs (criterion 34).
  ui.setLive = (on) => {
    ui.liveBadge.hidden = !on;
    const b = ui.navButtons.get('live');
    b.setAttribute('aria-label', t(on ? 'nav_live_running' : 'nav_live'));
  };
  ui.setBadges = (counts) => {
    for (const item of NAV_ITEMS) {
      if (!item.kinds && !item.total) continue;
      const badge = ui.badges.get(item.id);
      const b = ui.navButtons.get(item.id);
      if (!counts) {
        badge.textContent = '';
        badge.hidden = true;
        b.setAttribute('aria-label', t(item.label));
        continue;
      }
      const n = (item.kinds || Object.keys(counts)).reduce((sum, kind) => sum + (counts[kind] || 0), 0);
      badge.textContent = String(n);
      badge.hidden = n === 0;
      b.setAttribute('aria-label', t('nav_count', { label: t(item.label), n }));
    }
    syncMode();
  };
  ui.openChat = openChat;
  ui.collapseChat = collapseChat;
  ui.toggleChat = toggleChat;
  ui.closeChatDrawer = closeChatDrawer;
  ui.closeNav = closeNav;
  ui.drawerMode = drawerMode;
  ui.navOpen = () => shell.classList.contains('nav-open');
  ui.chatDrawerOpen = () => shell.classList.contains('drawer-open');
  ui.toggleTheme = () => ui.themeButton.click();

  paintTheme();
  syncMode();
  return ui;
}
