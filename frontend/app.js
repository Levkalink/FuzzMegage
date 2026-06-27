// ============================================================
// FuzzPanel — Frontend Application
// ============================================================

// ============================================================
// Translations (i18n)
// ============================================================
const TRANSLATIONS = {
  en: {
    'sidebar.server':  'Server',
    'sidebar.jobs':    'Jobs',
    'sidebar.no-jobs': 'No jobs yet',
    'btn.new-job':     '+ New Job',
    'btn.notifications': 'Notifications',
    'btn.harnesses':   '↓ Harnesses',
    'harnesses.title': 'Harness Library',
    'harnesses.desc':  'Pre-written fuzz harnesses for common targets. Copy the harness file to your repo root, then use the Build Command shown.',
    'btn.stop':        'Stop',
    'btn.delete':      'Delete',
    'btn.download-log':'↓ Log',
    'btn.cleanup':     'Cleanup',
    'btn.cancel':      'Cancel',
    'btn.start':       'Start Fuzzing',
    'btn.save':        'Save',
    'btn.send-test':   'Send test',
    'btn.sarif':       '↓ SARIF',
    'btn.corpus-refresh': '↻ Refresh',
    'btn.cov-measure': 'Measure now',
    'btn.browse':      'Browse archive…',
    'btn.download':    '↓ Download',
    'empty.select':    'Select a job or create a new one',
    'metric.exec':     'exec / sec',
    'metric.paths':    'paths found',
    'metric.crashes':  'unique crashes',
    'metric.corpus':   'corpus size',
    'metric.runtime':  'runtime',
    'metric.stability':'stability',
    'metric.bitmap':   'bitmap cvg',
    'metric.edges':    'edges found',
    'metric.cycles':   'cycles done',
    'metric.favs':     'pending favs',
    'metric.hangs':    'unique hangs',
    'metric.cwf':      'cycles w/o finds',
    'tab.logs':        'Live Logs',
    'tab.crashes':     'Crashes',
    'tab.coverage':    'Coverage',
    'tab.corpus':      'Corpus',
    'chart.paths':     'Paths found (coverage)',
    'chart.exec':      'Executions / sec',
    'modal.new-job':   'New Fuzzing Job',
    'field.job-name':  'Job Name',
    'field.source':    'Source',
    'field.build':     'Build Command',
    'field.binary':    'Fuzz Target Binary',
    'field.engine':    'Fuzzing Engine',
    'field.duration':  'Duration',
    'field.cores':     'Parallel Cores',
    'field.dict':      'Dictionary File',
    'field.sanitizers':'Sanitizers',
    'field.corpus':    'Initial Corpus Directory',
    'field.events':    'Events',
    'field.to':        'To',
    'field.from':      'From',
    'field.smtp-host': 'SMTP Host',
    'field.smtp-port': 'Port',
    'field.smtp-user': 'Username',
    'field.smtp-pass': 'Password',
    'src.git':         'Git URL',
    'src.path':        'Local Path',
    'src.upload':      'Upload Archive',
    'hint.relative':   '(relative to source root)',
    'hint.cores':      '(AFL++: 1 master + N-1 slaves)',
    'hint.optional':   '(optional)',
    'settings.title':  'Notification Settings',
    'settings.enabled':'Enable notifications',
    'settings.webhook':'Webhook',
    'settings.email':  'Email (SMTP)',
    'settings.starttls':'Use STARTTLS',
    'ev.crash':        'Crash found',
    'ev.stall':        'Stall detected',
    'ev.done':         'Job completed',
    'ev.fail':         'Job failed',
    'crash.title':     'Crash Detail',
    'corpus.empty':    'No corpus files yet — start a fuzzing job first',
    'cov.empty':       'No coverage data yet',
    'crashes.empty':   'No crashes recorded',
    'log.all':         'All',
    'log.crash':       'Crashes',
    'log.path':        'Paths',
    'log.info':        'Info',
    'btn.clear-logs':  'Clear',
    'dur.unlimited':   'Unlimited',
    'dur.1h':          '1 hour',
    'dur.6h':          '6 hours',
    'dur.24h':         '24 hours',
    'theme.light':     '☀ Light',
    'theme.dark':      '☾ Dark',
    'ph.job-name':     'e.g. libpng-fuzz',
    'corpus.files':    'files',
    'corpus.total':    'total',
    'corpus.clear':    'Clear directory',
    'cov.remeasure':   '↻ Re-measure',
    'cov.html-report': 'Open HTML report ↗',
    'btn.verify':          '✓ Verify fix',
    'btn.reverify':        '↻ Re-verify',
    'verify.title':        'Regression Check',
    'verify.build-cmd':    'Build command (runs in jobs/<id>/src/)',
    'verify.run':          'Run',
    'verify.running':      'Building & testing…',
    'verify.fixed':        'Fixed ✓',
    'verify.still-crashes':'Still crashes ✗',
    'verify.error':        'Build / run error',
    'verify.output':       'Output',
    'crash.summary':   'Summary',
    'crash.signal':    'Signal',
    'crash.size':      'Size',
    'crash.stack':     'Stack trace',
    'crash.filename':  'Filename',
    'crash.hash':      'Stack hash (dedup key)',
    'crash.original':  'original',
    'crash.minimized': 'minimized',
    'corpus.confirm-clear': 'Delete all files from',
    'nav.dashboard':    'Dashboard',
    'dash.title':       'Dashboard',
    'dash.total-jobs':  'Total Jobs',
    'dash.running':     'Running',
    'dash.building':    'Building',
    'dash.stopped':     'Stopped',
    'dash.crashes':     'Total Crashes',
    'dash.paths':       'Total Paths',
    'dash.exec':        'Exec/sec (Σ)',
    'dash.jobs-section':'Jobs',
    'dash.recent-crashes':'Recent Crashes',
    'dash.server-load': 'Server Load (5 min)',
    'dash.no-crashes':  'No crashes yet',
    'dash.no-jobs':     'No jobs yet',
    'dash.view':        'View →',
    'col.name':         'Name',
    'col.engine':       'Engine',
    'col.status':       'Status',
    'col.exec':         'Exec/s',
    'col.paths':        'Paths',
    'col.crashes':      'Crashes',
    'col.runtime':      'Runtime',
    'status.running':   'running',
    'status.stopped':   'stopped',
    'status.building':  'building',
    'status.crashed':   'crashed',
    'status.pending':   'pending',
  },
  ru: {
    'sidebar.server':  'Сервер',
    'sidebar.jobs':    'Задания',
    'sidebar.no-jobs': 'Нет заданий',
    'btn.new-job':     '+ Создать',
    'btn.notifications': 'Уведомления',
    'btn.harnesses':   '↓ Харнесы',
    'harnesses.title': 'Библиотека харнесов',
    'harnesses.desc':  'Готовые харнесы для популярных целей. Скопируй файл в корень репозитория и используй команду сборки из карточки.',
    'btn.stop':        'Стоп',
    'btn.delete':      'Удалить',
    'btn.download-log':'↓ Лог',
    'btn.cleanup':     'Очистка',
    'btn.cancel':      'Отмена',
    'btn.start':       'Запустить фаззинг',
    'btn.save':        'Сохранить',
    'btn.send-test':   'Тест',
    'btn.sarif':       '↓ SARIF',
    'btn.corpus-refresh': '↻ Обновить',
    'btn.cov-measure': 'Измерить сейчас',
    'btn.browse':      'Выбрать архив…',
    'btn.download':    '↓ Скачать',
    'empty.select':    'Выберите задание или создайте новое',
    'metric.exec':     'запусков / сек',
    'metric.paths':    'путей найдено',
    'metric.crashes':  'уникальных крашей',
    'metric.corpus':   'размер корпуса',
    'metric.runtime':  'время работы',
    'metric.stability':'стабильность',
    'metric.bitmap':   'покрытие bitmap',
    'metric.edges':    'рёбер найдено',
    'metric.cycles':   'циклов выполнено',
    'metric.favs':     'ожидающих favs',
    'metric.hangs':    'зависаний',
    'metric.cwf':      'циклов без находок',
    'tab.logs':        'Логи',
    'tab.crashes':     'Крашей',
    'tab.coverage':    'Покрытие',
    'tab.corpus':      'Корпус',
    'chart.paths':     'Пути (покрытие)',
    'chart.exec':      'Запусков / сек',
    'modal.new-job':   'Новое задание',
    'field.job-name':  'Название',
    'field.source':    'Источник',
    'field.build':     'Команда сборки',
    'field.binary':    'Целевой бинарь',
    'field.engine':    'Движок фаззинга',
    'field.duration':  'Длительность',
    'field.cores':     'Параллельных ядер',
    'field.dict':      'Файл словаря',
    'field.sanitizers':'Санитайзеры',
    'field.corpus':    'Начальный корпус',
    'field.events':    'События',
    'field.to':        'Кому',
    'field.from':      'От',
    'field.smtp-host': 'SMTP сервер',
    'field.smtp-port': 'Порт',
    'field.smtp-user': 'Логин',
    'field.smtp-pass': 'Пароль',
    'src.git':         'Git URL',
    'src.path':        'Локальный путь',
    'src.upload':      'Загрузить архив',
    'hint.relative':   '(относительно корня проекта)',
    'hint.cores':      '(AFL++: 1 мастер + N-1 слейв)',
    'hint.optional':   '(опционально)',
    'settings.title':  'Настройки уведомлений',
    'settings.enabled':'Включить уведомления',
    'settings.webhook':'Вебхук',
    'settings.email':  'Email (SMTP)',
    'settings.starttls':'Использовать STARTTLS',
    'ev.crash':        'Краш найден',
    'ev.stall':        'Зависание',
    'ev.done':         'Задание завершено',
    'ev.fail':         'Ошибка задания',
    'crash.title':     'Детали краша',
    'corpus.empty':    'Корпус пуст — запустите задание',
    'cov.empty':       'Данных о покрытии нет',
    'crashes.empty':   'Крашей не обнаружено',
    'log.all':         'Все',
    'log.crash':       'Крашей',
    'log.path':        'Пути',
    'log.info':        'Инфо',
    'btn.clear-logs':  'Очистить',
    'dur.unlimited':   'Без ограничений',
    'dur.1h':          '1 час',
    'dur.6h':          '6 часов',
    'dur.24h':         '24 часа',
    'theme.light':     '☀ Светлая',
    'theme.dark':      '☾ Тёмная',
    'ph.job-name':     'напр. libpng-fuzz',
    'corpus.files':    'файлов',
    'corpus.total':    'всего',
    'corpus.clear':    'Очистить директорию',
    'cov.remeasure':   '↻ Перемерить',
    'cov.html-report': 'Открыть HTML ↗',
    'btn.verify':          '✓ Проверить фикс',
    'btn.reverify':        '↻ Перепроверить',
    'verify.title':        'Регресс-тест',
    'verify.build-cmd':    'Команда сборки (в jobs/<id>/src/)',
    'verify.run':          'Запустить',
    'verify.running':      'Сборка и тестирование…',
    'verify.fixed':        'Исправлено ✓',
    'verify.still-crashes':'Всё ещё крашит ✗',
    'verify.error':        'Ошибка сборки / запуска',
    'verify.output':       'Вывод',
    'crash.summary':   'Описание',
    'crash.signal':    'Сигнал',
    'crash.size':      'Размер',
    'crash.stack':     'Стек вызовов',
    'crash.filename':  'Имя файла',
    'crash.hash':      'Хеш стека (дедупликация)',
    'crash.original':  'оригинал',
    'crash.minimized': 'минимизирован',
    'corpus.confirm-clear': 'Удалить все файлы из',
    'nav.dashboard':    'Дашборд',
    'dash.title':       'Дашборд',
    'dash.total-jobs':  'Заданий всего',
    'dash.running':     'Запущено',
    'dash.building':    'Сборка',
    'dash.stopped':     'Остановлено',
    'dash.crashes':     'Крашей всего',
    'dash.paths':       'Путей всего',
    'dash.exec':        'Запусков/сек (Σ)',
    'dash.jobs-section':'Задания',
    'dash.recent-crashes':'Последние крашей',
    'dash.server-load': 'Нагрузка сервера (5 мин)',
    'dash.no-crashes':  'Крашей ещё нет',
    'dash.no-jobs':     'Нет заданий',
    'dash.view':        'Открыть →',
    'col.name':         'Название',
    'col.engine':       'Движок',
    'col.status':       'Статус',
    'col.exec':         'Запусков/с',
    'col.paths':        'Путей',
    'col.crashes':      'Крашей',
    'col.runtime':      'Время',
    'status.running':   'запущено',
    'status.stopped':   'остановлено',
    'status.building':  'сборка',
    'status.crashed':   'ошибка',
    'status.pending':   'ожидание',
  },
};

function t(key) {
  return TRANSLATIONS[state.lang]?.[key] ?? TRANSLATIONS.en[key] ?? key;
}

function applyLang(lang) {
  state.lang = lang;
  localStorage.setItem('fp-lang', lang);
  document.documentElement.lang = lang;

  // Update lang buttons
  document.querySelectorAll('.lang-btn').forEach(b =>
    b.classList.toggle('active', b.dataset.lang === lang));

  // Update all data-i18n text nodes
  document.querySelectorAll('[data-i18n]').forEach(el => {
    const v = t(el.dataset.i18n);
    if (v) el.textContent = v;
  });

  // Update placeholders
  document.querySelectorAll('[data-i18n-ph]').forEach(el => {
    const v = t(el.dataset.i18nPh);
    if (v) el.placeholder = v;
  });

  // Update select options
  document.querySelectorAll('[data-i18n-opt]').forEach(el => {
    const v = t(el.dataset.i18nOpt);
    if (v) el.textContent = v;
  });

  // Update theme toggle label
  const themeBtn = el('btn-theme');
  if (themeBtn) {
    const isDark = document.documentElement.dataset.theme === 'dark';
    themeBtn.textContent = isDark ? t('theme.light') : t('theme.dark');
  }

  // Re-render dynamic panels
  if (state.isDashboard) {
    renderDashboard();
  } else if (state.selectedId) {
    renderCrashes();
    renderCorpus();
    if (state.activeTab === 'coverage' && state._lastCoverage)
      renderCoverage(state._lastCoverage);
  }
}

function applyTheme(theme) {
  state.theme = theme;
  localStorage.setItem('fp-theme', theme);
  document.documentElement.dataset.theme = theme;
  const btn = el('btn-theme');
  if (btn) btn.textContent = theme === 'dark' ? t('theme.light') : t('theme.dark');
}

function toggleTheme() {
  applyTheme(state.theme === 'dark' ? 'light' : 'dark');
}

const CONFIG = {
  apiBase:     `${location.protocol}//${location.host}/api`,
  wsUrl:       `${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws`,
  demo:        false,
  tickMs:      2000,
  chartWindow: 120,
  logMax:      1000,
};

// ============================================================
// State
// ============================================================
const state = {
  jobs:         [],
  selectedId:   null,
  logFilter:    'all',
  logs:         {},
  jobStats:     {},
  chartData:    {},
  charts:       {},
  crashes:      {},    // { jobId: [CrashReport, ...] }
  corpus:       {},    // { jobId: { dirs: [...] } }
  corpusDirIdx: 0,
  server:       {},
  ws:           null,
  activeTab:    'logs',
  _uploadedPath: null,
  lang:           localStorage.getItem('fp-lang')  || 'en',
  theme:          localStorage.getItem('fp-theme') || 'dark',
  isDashboard:    false,
  serverHistory:  [],   // last 150 applyServerStats samples (~5 min)
  recentCrashes:  [],   // global cross-job, last 30
};

// ============================================================
// Demo seed data
// ============================================================
const DEMO_SEED_JOBS = [
  { id: 'j1', name: 'libpng-fuzz',  engine: 'afl++',     status: 'running', crashes: 3,  src: 'github.com/glennrp/libpng' },
  { id: 'j2', name: 'zlib-harness', engine: 'libfuzzer', status: 'running', crashes: 0,  src: 'github.com/madler/zlib'    },
  { id: 'j3', name: 'openssl-tls',  engine: 'ensemble',  status: 'stopped', crashes: 11, src: '/opt/openssl/src'          },
];
const _demo = {};

// ============================================================
// Data source
// ============================================================
function startDataSource() {
  if (CONFIG.demo) { startDemo(); return; }

  const connect = () => {
    state.ws = new WebSocket(CONFIG.wsUrl);
    state.ws.onopen    = () => setBadge('LIVE', true);
    state.ws.onmessage = e  => handleWsMessage(JSON.parse(e.data));
    state.ws.onclose   = ()  => { setBadge('OFFLINE', false); setTimeout(connect, 3000); };
    state.ws.onerror   = ()  => {};
  };
  connect();
}

function sendWs(msg) {
  if (state.ws?.readyState === WebSocket.OPEN)
    state.ws.send(JSON.stringify(msg));
}

function handleWsMessage(msg) {
  switch (msg.type) {
    case 'server_stats':   applyServerStats(msg.data);                              break;
    case 'job_stats':
      applyJobStats(msg.job_id, msg.data);
      if (state.isDashboard) renderDashboard();
      break;
    case 'log':            pushLog(msg.job_id, msg.data);                          break;
    case 'jobs_list':
      state.jobs = msg.data;
      renderJobsList();
      if (state.isDashboard) renderDashboard();
      break;
    case 'crash_triaged':
      addCrash(msg.job_id, msg.data);
      // track globally for dashboard
      const jobMeta = state.jobs.find(j => j.id === msg.job_id);
      const enriched = { ...msg.data, _jobName: jobMeta?.name || msg.job_id };
      state.recentCrashes.push(enriched);
      if (state.recentCrashes.length > 30) state.recentCrashes.shift();
      if (state.isDashboard) renderDashRecentCrashes();
      break;
    case 'crashes_list':   state.crashes[msg.job_id] = msg.data; renderCrashes();  break;
    case 'plot_data':      seedChartFromHistory(msg.job_id, msg.data);             break;
    case 'stall_warning':  applyStallWarning(msg.job_id, msg.reason);             break;
    case 'coverage':       applyCoverage(msg.job_id, msg.data);                    break;
  }
}

// ============================================================
// Demo mode
// ============================================================
function startDemo() {
  setBadge('DEMO', false);
  state.jobs = DEMO_SEED_JOBS.map(j => ({ ...j }));
  state.jobs.forEach(initDemoJob);
  renderJobsList();
  if (state.jobs.length) selectJob(state.jobs[0].id);
  setInterval(demoTick, CONFIG.tickMs);
}

function initDemoJob(job) {
  _demo[job.id] = {
    exec: 3000 + Math.random() * 2500, paths: 20 + Math.floor(Math.random() * 150),
    crashes: job.crashes ?? 0, corpus: 200 + Math.floor(Math.random() * 700),
    stability: 94 + Math.random() * 5, runtime: job.status === 'stopped' ? 3600 + Math.random() * 10800 : Math.random() * 1800,
    bitmap: 1 + Math.random() * 6, edges: 1000 + Math.floor(Math.random() * 4000),
    cycles: Math.floor(Math.random() * 20), favs: Math.floor(Math.random() * 30),
  };
  state.logs[job.id]    = [];
  state.crashes[job.id] = [];
  state.chartData[job.id] = { labels: [], coverage: [], exec: [] };

  if (job.status === 'stopped') {
    const s = _demo[job.id];
    pushLog(job.id, { ts: '--:--:--', level: 'info',  msg: `job stopped after ${fmtDuration(s.runtime)}` });
    pushLog(job.id, { ts: '--:--:--', level: 'info',  msg: `total paths: ${s.paths} | crashes: ${s.crashes}` });
  }
}

function demoTick() {
  applyServerStats({
    cpu_percent: 20 + Math.random() * 60, ram_used_gb: 1.0 + Math.random() * 0.5,
    ram_total_gb: 1.9, disk_used_gb: 47, disk_total_gb: 79,
    load_1m: 0.08 + Math.random() * 0.35, load_5m: 0.1 + Math.random() * 0.25,
  });

  state.jobs.forEach(job => {
    if (job.status !== 'running') return;
    const s = _demo[job.id];
    s.exec      = Math.max(500, s.exec + (Math.random() - 0.48) * 400);
    s.stability = Math.min(100, Math.max(78, s.stability + (Math.random() - 0.5) * 0.4));
    s.runtime  += CONFIG.tickMs / 1000;
    s.bitmap    = Math.min(25, s.bitmap + Math.random() * 0.05);
    s.cycles   += Math.random() < 0.1 ? 1 : 0;

    if (Math.random() < 0.30) {
      s.paths++; s.corpus++;
      pushLog(job.id, { ts: now(), level: 'path',
        msg: `new path found (id:${pad6(s.paths)}) — total edges: ${s.paths * 7 + Math.floor(Math.random()*10)}` });
    }
    if (Math.random() < 0.02) {
      s.crashes++; job.crashes = s.crashes;
      const cid = `crash-${rndHex(8)}`;
      const types = ['heap-buffer-overflow','use-after-free','stack-buffer-overflow','double-free'];
      const etype = types[Math.floor(Math.random() * types.length)];
      pushLog(job.id, { ts: now(), level: 'crash',
        msg: `CRASH detected! [PROBABLY_EXPLOITABLE] ${etype} in fuzz_target` });
      addCrash(job.id, {
        id: cid, job_id: job.id, filename: `id:${pad6(s.crashes)},sig:11,...`,
        signal: 11, error_type: etype,
        summary: `${etype} in fuzz_target /src/target.c:${42 + Math.floor(Math.random()*100)}`,
        stack_hash: rndHex(16),
        stack_frames: [`fuzz_target`, `LLVMFuzzerTestOneInput`, `main`],
        original_size: 150 + Math.floor(Math.random() * 800),
        minimized_size: 4 + Math.floor(Math.random() * 28),
        severity: 'PROBABLY_EXPLOITABLE', duplicate_of: null,
        found_at: Date.now() / 1000, triaged: true,
      });
    }
    if (Math.random() < 0.08) {
      pushLog(job.id, { ts: now(), level: 'info',
        msg: `exec: ${Math.round(s.exec).toLocaleString()}/s | paths: ${s.paths} | cvg: ${s.bitmap.toFixed(1)}%` });
    }

    applyJobStats(job.id, {
      exec_per_sec: Math.round(s.exec), paths_found: s.paths,
      unique_crashes: s.crashes, unique_hangs: 0, corpus_count: s.corpus,
      stability: s.stability.toFixed(1), runtime_sec: Math.round(s.runtime),
      bitmap_cvg: s.bitmap.toFixed(2), edges_found: s.edges,
      total_edges: 55000, cycles_done: s.cycles, cycles_wo_finds: 0,
      pending_favs: s.favs,
    });
  });
}

// ============================================================
// Apply data to DOM
// ============================================================
function applyServerStats(d) {
  state.server = d;
  const ramPct  = (d.ram_used_gb  / d.ram_total_gb)  * 100;
  const diskPct = (d.disk_used_gb / d.disk_total_gb) * 100;
  setBar('cpu-bar',  d.cpu_percent); el('cpu-val').textContent  = `${d.cpu_percent.toFixed(0)}%`;
  setBar('ram-bar',  ramPct);        el('ram-val').textContent  = `${d.ram_used_gb.toFixed(1)}G`;
  setBar('disk-bar', diskPct);       el('disk-val').textContent = `${d.disk_used_gb}G`;
  el('load-val').textContent = `${d.load_1m.toFixed(2)}`;

  // Track history for dashboard server chart (max 150 = ~5 min at 2s)
  state.serverHistory.push(d);
  if (state.serverHistory.length > 150) state.serverHistory.shift();
  if (state.isDashboard) renderServerChart();
}

function setBar(id, pct) {
  const fill = el(id);
  fill.style.width = `${Math.min(100, pct).toFixed(1)}%`;
  fill.className   = 'progress-fill' + (pct > 90 ? ' danger' : pct > 72 ? ' warn' : '');
}

function applyJobStats(jobId, data) {
  state.jobStats[jobId] = data;
  renderJobsList();
  if (state.selectedId !== jobId) return;

  el('m-exec').textContent      = Number(data.exec_per_sec).toLocaleString();
  el('m-paths').textContent     = Number(data.paths_found).toLocaleString();
  el('m-crashes').textContent   = data.unique_crashes;
  el('m-corpus').textContent    = Number(data.corpus_count).toLocaleString();
  el('m-runtime').textContent   = fmtDuration(data.runtime_sec);
  el('m-stability').textContent = data.stability !== '—' ? `${data.stability}%` : '—';

  // secondary metrics
  el('m-bitmap').textContent = data.bitmap_cvg !== '—' ? `${data.bitmap_cvg}%` : '—';
  el('m-edges').textContent  = data.edges_found != null ? Number(data.edges_found).toLocaleString() : '—';
  el('m-cycles').textContent = data.cycles_done != null ? data.cycles_done : '—';
  el('m-favs').textContent   = data.pending_favs != null ? data.pending_favs : '—';
  el('m-hangs').textContent  = data.unique_hangs != null ? data.unique_hangs : '—';
  el('m-cwf').textContent    = data.cycles_wo_finds != null ? data.cycles_wo_finds : '—';

  el('m-crash-card').classList.toggle('has-crashes', data.unique_crashes > 0);

  // push chart points
  const cd = state.chartData[jobId];
  if (!cd) return;
  cd.labels.push(now());
  cd.coverage.push(data.paths_found);
  cd.exec.push(data.exec_per_sec);
  if (cd.labels.length > CONFIG.chartWindow) {
    cd.labels.shift(); cd.coverage.shift(); cd.exec.shift();
  }
  const ch = state.charts[jobId];
  if (ch) {
    ch.coverage.data.labels           = cd.labels;
    ch.coverage.data.datasets[0].data = cd.coverage;
    ch.exec.data.labels               = cd.labels;
    ch.exec.data.datasets[0].data     = cd.exec;
    ch.coverage.update('none');
    ch.exec.update('none');
  }
}

function applyStallWarning(jobId, reason) {
  if (state.selectedId !== jobId) return;
  const bar = el('stall-bar');
  if (reason) {
    el('stall-msg').textContent = `Fuzzer stall: ${reason}`;
    bar.style.display = 'flex';
  } else {
    bar.style.display = 'none';
  }
}

// ============================================================
// Jobs list
// ============================================================
function renderJobsList() {
  const container = el('jobs-list');
  if (!state.jobs.length) {
    container.innerHTML = '<div class="empty-state">No jobs yet</div>';
    return;
  }
  container.innerHTML = state.jobs.map(job => {
    const stats   = state.jobStats[job.id];
    const crashes = stats?.unique_crashes ?? job.crashes ?? 0;
    return `
      <div class="job-item ${state.selectedId === job.id ? 'active' : ''}" data-id="${job.id}">
        <span class="status-dot ${job.status}"></span>
        <span class="job-item-name">${esc(job.name)}</span>
        ${crashes > 0 ? `<span class="job-item-crashes">${crashes}</span>` : ''}
      </div>`;
  }).join('');
  container.querySelectorAll('.job-item').forEach(item =>
    item.addEventListener('click', () => selectJob(item.dataset.id))
  );
}

// ============================================================
// Job selection
// ============================================================
function selectJob(jobId) {
  state.selectedId = jobId;
  state.isDashboard = false;
  const job = state.jobs.find(j => j.id === jobId);
  if (!job) return;

  el('dashboard').style.display   = 'none';
  el('empty-main').style.display  = 'none';
  el('job-detail').style.display  = 'flex';
  el('nav-dashboard')?.classList.remove('active');
  el('detail-name').textContent   = job.name;
  el('detail-engine').textContent = job.engine;
  el('detail-source').textContent = job.src ?? '';
  el('detail-source').style.display = job.src ? '' : 'none';
  el('detail-dot').className = `status-dot ${job.status}`;
  el('btn-stop').disabled    = job.status !== 'running';
  el('stall-bar').style.display = 'none';

  // reset metrics
  ['m-exec','m-paths','m-crashes','m-corpus','m-runtime','m-stability',
   'm-bitmap','m-edges','m-cycles','m-favs','m-hangs','m-cwf']
    .forEach(id => el(id).textContent = '—');
  el('m-crash-card').classList.remove('has-crashes');

  state.corpusDirIdx = 0;
  initCharts(jobId);
  renderLogs(jobId);
  renderCrashes();
  renderCorpus();
  renderJobsList();

  // update tab badge
  updateCrashBadge(jobId);

  // apply known stats
  const s = state.jobStats[jobId];
  if (s) applyJobStats(jobId, s);

  // request crashes and plot history from backend
  sendWs({ type: 'get_crashes',   job_id: jobId });
  sendWs({ type: 'get_plot_data', job_id: jobId });
}

// ============================================================
// Charts
// ============================================================
function chartOpt() {
  const isDark = document.documentElement.dataset.theme === 'dark';
  return {
    responsive: true, maintainAspectRatio: false, animation: false,
    elements: { point: { radius: 0 }, line: { tension: 0.35, borderWidth: 1.5 } },
    scales: {
      x: { display: false },
      y: {
        grid:  { color: isDark ? 'rgba(255,255,255,.05)' : 'rgba(0,0,0,.06)' },
        ticks: { color: isDark ? '#6e7681' : '#6B7280', font: { size: 10 }, maxTicksLimit: 4 },
      },
    },
    plugins: { legend: { display: false } },
  };
}

function initCharts(jobId) {
  const existing = state.charts[jobId];
  if (existing) { existing.coverage.destroy(); existing.exec.destroy(); }
  if (!state.chartData[jobId])
    state.chartData[jobId] = { labels: [], coverage: [], exec: [] };
  const cd = state.chartData[jobId];
  state.charts[jobId] = {
    coverage: new Chart(el('chart-coverage').getContext('2d'), {
      type: 'line', options: chartOpt(),
      data: { labels: cd.labels, datasets: [{
        data: cd.coverage, borderColor: '#10B981', backgroundColor: 'rgba(16,185,129,.08)', fill: true,
      }]},
    }),
    exec: new Chart(el('chart-exec').getContext('2d'), {
      type: 'line', options: chartOpt(),
      data: { labels: cd.labels, datasets: [{
        data: cd.exec, borderColor: '#0098C3', backgroundColor: 'rgba(0,152,195,.08)', fill: true,
      }]},
    }),
  };
}

function seedChartFromHistory(jobId, rows) {
  if (!rows.length || state.selectedId !== jobId) return;
  if (!state.chartData[jobId])
    state.chartData[jobId] = { labels: [], coverage: [], exec: [] };
  const cd = state.chartData[jobId];

  // only seed if chart is currently empty
  if (cd.labels.length > 0) return;

  rows.forEach(r => {
    const t = new Date(r.timestamp * 1000);
    cd.labels.push(`${t.getHours()}:${String(t.getMinutes()).padStart(2,'0')}`);
    cd.coverage.push(r.paths_total);
    cd.exec.push(r.execs_per_sec);
  });

  // trim to window
  while (cd.labels.length > CONFIG.chartWindow) {
    cd.labels.shift(); cd.coverage.shift(); cd.exec.shift();
  }

  const ch = state.charts[jobId];
  if (ch) {
    ch.coverage.data.labels           = cd.labels;
    ch.coverage.data.datasets[0].data = cd.coverage;
    ch.exec.data.labels               = cd.labels;
    ch.exec.data.datasets[0].data     = cd.exec;
    ch.coverage.update('none');
    ch.exec.update('none');
  }
}

// ============================================================
// Logs
// ============================================================
function pushLog(jobId, entry) {
  if (!state.logs[jobId]) state.logs[jobId] = [];
  state.logs[jobId].push(entry);
  if (state.logs[jobId].length > CONFIG.logMax) state.logs[jobId].shift();
  if (state.selectedId !== jobId || state.activeTab !== 'logs') return;
  if (!matchFilter(entry.level)) return;
  const viewer = el('log-viewer');
  const atBottom = viewer.scrollHeight - viewer.scrollTop - viewer.clientHeight < 60;
  viewer.appendChild(buildLogLine(entry));
  while (viewer.children.length > CONFIG.logMax) viewer.removeChild(viewer.firstChild);
  if (atBottom) viewer.scrollTop = viewer.scrollHeight;
}

function renderLogs(jobId) {
  const viewer = el('log-viewer');
  viewer.innerHTML = '';
  (state.logs[jobId] ?? []).filter(e => matchFilter(e.level))
    .forEach(e => viewer.appendChild(buildLogLine(e)));
  viewer.scrollTop = viewer.scrollHeight;
}

function buildLogLine(entry) {
  const div = document.createElement('div');
  div.className     = 'log-line';
  div.dataset.level = entry.level;
  div.innerHTML = `
    <span class="log-ts">${esc(entry.ts)}</span>
    <span class="log-level">[${entry.level.toUpperCase()}]</span>
    <span class="log-msg">${esc(entry.msg)}</span>`;
  return div;
}

function matchFilter(level) {
  return state.logFilter === 'all' || state.logFilter === level;
}

// ============================================================
// Crashes
// ============================================================
function addCrash(jobId, crash) {
  if (!state.crashes[jobId]) state.crashes[jobId] = [];
  // deduplicate by id
  if (!state.crashes[jobId].find(c => c.id === crash.id)) {
    state.crashes[jobId].push(crash);
  }
  updateCrashBadge(jobId);
  if (state.selectedId === jobId && state.activeTab === 'crashes') renderCrashes();
}

function updateCrashBadge(jobId) {
  const badge = el('tab-crash-badge');
  const n = (state.crashes[jobId] ?? []).length;
  if (n > 0) { badge.textContent = n; badge.style.display = ''; }
  else badge.style.display = 'none';
}

function renderCrashes() {
  const jobId = state.selectedId;
  const list  = el('crash-list');
  const items = state.crashes[jobId] ?? [];
  const cnt = el('crash-count');
  if (cnt) cnt.textContent = items.length ? `${items.length} crash${items.length > 1 ? 'es' : ''}` : '';
  if (!items.length) {
    list.innerHTML = '<div class="empty-state">No crashes recorded</div>';
    return;
  }
  list.innerHTML = items.map(c => `
    <div class="crash-item" data-id="${esc(c.id)}">
      <div class="crash-item-left">
        <span class="crash-severity sev-${c.severity.toLowerCase().replace(/ /g,'-')}">${esc(c.severity)}</span>
        <span class="crash-type">${esc(c.error_type)}</span>
        ${c.duplicate_of ? '<span class="crash-dup">DUP</span>' : ''}
      </div>
      <div class="crash-summary">${esc(c.summary)}</div>
      <div class="crash-meta">
        <span>sig:${c.signal}</span>
        <span>${c.original_size}B${c.minimized_size ? ` → ${c.minimized_size}B` : ''}</span>
        <span class="crash-stack-preview">${esc((c.stack_frames || []).slice(0,2).join(' → '))}</span>
      </div>
    </div>`).join('');

  list.querySelectorAll('.crash-item').forEach(item =>
    item.addEventListener('click', () => showCrashDetail(
      items.find(c => c.id === item.dataset.id)
    ))
  );
}

let _verifyingCrash = null;

function showCrashDetail(crash) {
  if (!crash) return;
  _verifyingCrash = crash;
  el('crash-modal-title').textContent = `${crash.error_type} — ${crash.severity}`;

  const dlBtn = el('crash-download-btn');
  if (dlBtn && !CONFIG.demo) {
    dlBtn.href = `${CONFIG.apiBase}/jobs/${crash.job_id}/crashes/${crash.id}/download`;
    dlBtn.style.display = '';
  } else if (dlBtn) {
    dlBtn.style.display = 'none';
  }

  const vBtn = el('crash-verify-btn');
  if (vBtn && !CONFIG.demo) {
    vBtn.style.display = '';
    vBtn.textContent = crash.verify_status ? t('btn.reverify') : t('btn.verify');
  }

  const job = state.jobs.find(j => j.id === crash.job_id);
  const buildCmd = job?.build_command || '';
  const vs = crash.verify_status;
  const vsBadgeCls = vs === 'fixed' ? 'verify-fixed'
                   : vs === 'still_crashes' ? 'verify-broken'
                   : vs === 'error' ? 'verify-error' : '';
  const vsLabel = vs === 'fixed'         ? t('verify.fixed')
               : vs === 'still_crashes'  ? t('verify.still-crashes')
               : vs === 'error'          ? t('verify.error') : '';
  const vo = crash.verify_output || '';

  el('crash-modal-body').innerHTML = `
    <div class="form-group">
      <label>${t('crash.summary')}</label>
      <div class="crash-detail-text">${esc(crash.summary)}</div>
    </div>
    <div class="form-row">
      <div class="form-group">
        <label>${t('crash.signal')}</label>
        <div class="crash-detail-text">${crash.signal} (${sigName(crash.signal)})</div>
      </div>
      <div class="form-group">
        <label>${t('crash.size')}</label>
        <div class="crash-detail-text">
          ${crash.original_size}B ${t('crash.original')}
          ${crash.minimized_size ? `→ ${crash.minimized_size}B ${t('crash.minimized')}` : ''}
        </div>
      </div>
    </div>
    <div class="form-group">
      <label>${t('crash.stack')}</label>
      <div class="crash-stack">${
        (crash.stack_frames || ['(no symbols — run with debug build)']).map((f,i) =>
          `<div class="crash-frame"><span class="frame-num">#${i}</span>${esc(f)}</div>`
        ).join('')
      }</div>
    </div>
    <div class="form-group">
      <label>${t('crash.filename')}</label>
      <div class="crash-detail-text mono">${esc(crash.filename)}</div>
    </div>
    <div class="form-group">
      <label>${t('crash.hash')}</label>
      <div class="crash-detail-text mono">${esc(crash.stack_hash)}</div>
    </div>
    <hr style="border:none;border-top:1px solid var(--border);margin:4px 0">
    <div class="form-group">
      <label style="display:flex;align-items:center;gap:8px">
        ${t('verify.title')}
        <span id="verify-result-badge" class="verify-result ${vsBadgeCls}"
              style="${vs ? '' : 'display:none'}">${esc(vsLabel)}</span>
      </label>
      <div style="display:flex;gap:8px;margin-top:6px">
        <input class="form-input" id="verify-build-cmd"
               value="${esc(buildCmd)}" placeholder="make fuzz" style="flex:1">
        <button class="btn btn-ghost btn-sm" id="btn-run-verify">${t('verify.run')}</button>
      </div>
      <span id="verify-status-msg"
            style="font-size:11px;color:var(--muted);display:block;margin-top:4px;min-height:16px"></span>
      <details id="verify-output-details" style="${vo ? '' : 'display:none'}">
        <summary style="font-size:11px;color:var(--muted);cursor:pointer;margin-bottom:4px">${t('verify.output')}</summary>
        <pre class="verify-output" id="verify-output-pre">${esc(vo)}</pre>
      </details>
    </div>
  `;

  el('btn-run-verify')?.addEventListener('click', () => {
    const cmd = el('verify-build-cmd')?.value.trim() || '';
    verifyCrash(_verifyingCrash, cmd);
  });

  el('crash-modal-overlay').classList.add('open');
}

async function verifyCrash(crash, buildCmd) {
  if (!crash || CONFIG.demo) return;
  const statusMsg = el('verify-status-msg');
  const resultBadge = el('verify-result-badge');
  const outputDetails = el('verify-output-details');
  const outputPre = el('verify-output-pre');
  const btn = el('btn-run-verify');

  if (btn) btn.disabled = true;
  if (statusMsg) statusMsg.textContent = t('verify.running');
  if (resultBadge) resultBadge.style.display = 'none';

  try {
    const r = await fetch(
      `${CONFIG.apiBase}/jobs/${crash.job_id}/crashes/${crash.id}/verify`,
      { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ build_cmd: buildCmd }) }
    );
    const res = await r.json();

    // Update local state cache
    const list = state.crashes[crash.job_id] || [];
    const found = list.find(c => c.id === crash.id);
    if (found) {
      found.verify_status = res.status;
      found.verify_output = res.run_output || res.message || '';
      _verifyingCrash = found;
    }

    // Update badge
    if (resultBadge) {
      const cls = { fixed: 'verify-fixed', still_crashes: 'verify-broken', error: 'verify-error' }[res.status] || '';
      const lbl = { fixed: t('verify.fixed'), still_crashes: t('verify.still-crashes'), error: t('verify.error') }[res.status] || res.status;
      resultBadge.className = `verify-result ${cls}`;
      resultBadge.textContent = lbl;
      resultBadge.style.display = '';
    }

    // Update output
    const out = res.run_output || res.build_output || res.message || '';
    if (out && outputPre && outputDetails) {
      outputPre.textContent = out;
      outputDetails.style.display = '';
      outputDetails.open = res.status !== 'fixed';
    }

    if (statusMsg) statusMsg.textContent = '';

    // Update the "verify" button label in modal header
    const vBtn = el('crash-verify-btn');
    if (vBtn) vBtn.textContent = t('btn.reverify');
  } catch (e) {
    if (statusMsg) statusMsg.textContent = `Error: ${e.message}`;
  } finally {
    if (btn) btn.disabled = false;
  }
}

function sigName(sig) {
  return { 6:'SIGABRT (ASAN)', 11:'SIGSEGV', 8:'SIGFPE', 4:'SIGILL', 15:'SIGTERM' }[sig] || `SIG${sig}`;
}

// ============================================================
// Corpus Browser
// ============================================================
async function loadCorpus(jobId) {
  if (CONFIG.demo) { renderCorpus(); return; }
  try {
    const r = await fetch(`${CONFIG.apiBase}/jobs/${jobId}/corpus`);
    state.corpus[jobId] = await r.json();
  } catch { state.corpus[jobId] = { dirs: [] }; }
  renderCorpus();
}

function renderCorpus() {
  const jobId = state.selectedId;
  const data  = state.corpus[jobId];
  const tabs  = el('corpus-dir-tabs');
  const list  = el('corpus-list');
  if (!list) return;

  if (!data || !data.dirs || !data.dirs.length) {
    if (tabs) tabs.innerHTML = '';
    list.innerHTML = `<div class="empty-state">${esc(t('corpus.empty'))}</div>`;
    return;
  }

  // dir tabs
  if (tabs) {
    tabs.innerHTML = data.dirs.map((d, i) => `
      <button class="corpus-dir-tab ${i === state.corpusDirIdx ? 'active' : ''}" data-idx="${i}">
        ${esc(d.label)} <span class="corpus-count-badge">${d.count}</span>
      </button>`).join('');
    tabs.querySelectorAll('.corpus-dir-tab').forEach(btn =>
      btn.addEventListener('click', () => {
        state.corpusDirIdx = parseInt(btn.dataset.idx);
        renderCorpus();
      }));
  }

  const dir = data.dirs[state.corpusDirIdx] ?? data.dirs[0];
  if (!dir || !dir.files.length) {
    list.innerHTML = '<div class="empty-state">No files in this directory</div>';
    return;
  }

  const totalSize = dir.files.reduce((s, f) => s + f.size, 0);
  list.innerHTML = `
    <div class="corpus-stats">
      <span>${dir.count} ${t('corpus.files')} · ${fmtSize(totalSize)} ${t('corpus.total')}</span>
      <button class="btn btn-ghost btn-sm" id="btn-corpus-clear-dir" style="color:var(--red);border-color:rgba(239,68,68,.3)">${t('corpus.clear')}</button>
    </div>
    ${dir.files.map(f => `
      <div class="corpus-item">
        <span class="corpus-item-name mono">${esc(f.name)}</span>
        <span class="corpus-item-size">${fmtSize(f.size)}</span>
        <div class="corpus-item-actions">
          <a class="btn btn-ghost btn-sm"
             href="${CONFIG.apiBase}/jobs/${jobId}/corpus/${encodeURIComponent(dir.label)}/${encodeURIComponent(f.name)}/download"
             download="${esc(f.name)}" title="Download">↓</a>
          <button class="btn btn-ghost btn-sm corpus-del"
                  data-name="${esc(f.name)}" data-dir="${esc(dir.label)}"
                  title="Delete">✕</button>
        </div>
      </div>`).join('')}`;

  list.querySelectorAll('.corpus-del').forEach(btn =>
    btn.addEventListener('click', () =>
      deleteCorpusFile(jobId, btn.dataset.dir, btn.dataset.name)));

  el('btn-corpus-clear-dir')?.addEventListener('click', () => {
    if (!confirm(`${t('corpus.confirm-clear')} "${dir.label}"?`)) return;
    clearCorpusDir(jobId, dir.label, dir.files);
  });
}

async function deleteCorpusFile(jobId, dirLabel, filename) {
  if (CONFIG.demo) return;
  await fetch(`${CONFIG.apiBase}/jobs/${jobId}/corpus/${encodeURIComponent(dirLabel)}/${encodeURIComponent(filename)}`, { method: 'DELETE' });
  await loadCorpus(jobId);
}

async function clearCorpusDir(jobId, dirLabel, files) {
  if (CONFIG.demo) return;
  await Promise.all(files.map(f =>
    fetch(`${CONFIG.apiBase}/jobs/${jobId}/corpus/${encodeURIComponent(dirLabel)}/${encodeURIComponent(f.name)}`, { method: 'DELETE' })
  ));
  await loadCorpus(jobId);
}

// ============================================================
// Download log / Cleanup / SARIF
// ============================================================
function downloadLog() {
  const jid = state.selectedId;
  if (!jid || CONFIG.demo) return;
  window.open(`${CONFIG.apiBase}/jobs/${jid}/log`, '_blank');
}

function exportSarif() {
  const jid = state.selectedId;
  if (!jid || CONFIG.demo) return;
  window.open(`${CONFIG.apiBase}/jobs/${jid}/crashes/sarif`, '_blank');
}

async function cleanupJob() {
  const jid = state.selectedId;
  if (!jid || CONFIG.demo) return;
  const job = state.jobs.find(j => j.id === jid);
  if (job?.status === 'running') { alert('Stop the job first.'); return; }
  if (!confirm('This will truncate log files and delete the build source directory. Continue?')) return;
  try {
    const r   = await fetch(`${CONFIG.apiBase}/jobs/${jid}/cleanup`, { method: 'POST' });
    const res = await r.json();
    if (r.ok) alert(`Cleanup done. Freed ${res.freed_mb} MB.`);
    else alert(`Cleanup failed: ${res.detail || 'unknown error'}`);
  } catch (e) { alert(`Error: ${e}`); }
}

// ============================================================
// Upload archive
// ============================================================
async function uploadArchive(file) {
  const status = el('f-upload-status');
  status.textContent = 'Uploading…';
  const fd = new FormData();
  fd.append('file', file);
  try {
    const r   = await fetch(`${CONFIG.apiBase}/upload`, { method: 'POST', body: fd });
    const res = await r.json();
    if (r.ok) {
      state._uploadedPath = res.path;
      el('f-source').value = res.path;
      status.textContent = `✓ Extracted: ${res.name}`;
      status.style.color = 'var(--green)';
    } else {
      status.textContent = `✗ ${res.detail}`;
      status.style.color = 'var(--red)';
    }
  } catch (e) {
    status.textContent = `✗ Upload failed`;
    status.style.color = 'var(--red)';
  }
}

// ============================================================
// Helpers
// ============================================================
function fmtSize(bytes) {
  if (bytes < 1024)       return `${bytes}B`;
  if (bytes < 1048576)    return `${(bytes / 1024).toFixed(1)}KB`;
  if (bytes < 1073741824) return `${(bytes / 1048576).toFixed(1)}MB`;
  return `${(bytes / 1073741824).toFixed(2)}GB`;
}

// ============================================================
// Dashboard
// ============================================================
let _serverChart = null;

function showDashboard() {
  state.isDashboard = true;
  state.selectedId  = null;
  el('dashboard').style.display   = 'flex';
  el('empty-main').style.display  = 'none';
  el('job-detail').style.display  = 'none';
  document.querySelectorAll('.job-item').forEach(i => i.classList.remove('active'));
  el('nav-dashboard')?.classList.add('active');
  renderDashboard();
}

function hideDashboard() {
  state.isDashboard = false;
  el('dashboard').style.display = 'none';
  el('nav-dashboard')?.classList.remove('active');
}

function renderDashboard() {
  if (!state.isDashboard) return;

  const running      = state.jobs.filter(j => j.status === 'running');
  const totalCrashes = state.jobs.reduce((s, j) => s + (j.crashes || 0), 0);
  const totalPaths   = state.jobs.reduce((s, j) => {
    const st = state.jobStats[j.id];
    return s + (Number(st?.paths_found) || Number(j.paths_found) || 0);
  }, 0);
  const totalExec = running.reduce((s, j) => {
    const st = state.jobStats[j.id];
    return s + (Number(st?.exec_per_sec) || 0);
  }, 0);

  el('dc-total').textContent   = state.jobs.length;
  el('dc-running').textContent = running.length;
  el('dc-crashed').textContent = state.jobs.filter(j => j.status === 'crashed' || j.status === 'stopped').length;
  el('dc-crashes').textContent = totalCrashes;
  el('dc-paths').textContent   = totalPaths.toLocaleString();
  el('dc-exec').textContent    = Math.round(totalExec).toLocaleString();

  renderDashJobsTable();
  renderDashRecentCrashes();
  renderServerChart();
}

function renderDashJobsTable() {
  const tbody = el('dash-jobs-tbody');
  if (!tbody) return;
  if (!state.jobs.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="dash-empty-cell">${esc(t('dash.no-jobs'))}</td></tr>`;
    return;
  }
  tbody.innerHTML = state.jobs.map(job => {
    const st      = state.jobStats[job.id] || {};
    const exec    = Number(st.exec_per_sec || 0);
    const paths   = Number(st.paths_found  || job.paths_found || 0);
    const runtime = Number(st.runtime_sec  || job.runtime_sec || 0);
    const crashes = job.crashes || 0;
    const statusTx = t(`status.${job.status}`) || job.status;

    return `
      <tr class="dash-row">
        <td class="dash-cell-name">
          <span class="status-dot ${job.status}" style="margin-right:7px;flex-shrink:0"></span>
          <span>${esc(job.name)}</span>
        </td>
        <td><span class="engine-badge" style="font-size:9px">${esc(job.engine)}</span></td>
        <td><span class="status-pill sp-${job.status}">${esc(statusTx)}</span></td>
        <td class="dash-num">${job.status === 'running' ? exec.toLocaleString() : '—'}</td>
        <td class="dash-num">${paths.toLocaleString()}</td>
        <td class="dash-num ${crashes > 0 ? 'dash-num-red' : ''}">${crashes}</td>
        <td class="dash-num">${runtime ? fmtDuration(runtime) : '—'}</td>
        <td><button class="btn btn-ghost btn-sm dash-view-btn" data-id="${esc(job.id)}">${t('dash.view')}</button></td>
      </tr>`;
  }).join('');

  tbody.querySelectorAll('.dash-view-btn').forEach(btn =>
    btn.addEventListener('click', () => {
      hideDashboard();
      selectJob(btn.dataset.id);
    })
  );
}

function renderDashRecentCrashes() {
  const wrap = el('dash-recent-crashes');
  if (!wrap) return;
  if (!state.recentCrashes.length) {
    wrap.innerHTML = `<div class="dash-empty">${esc(t('dash.no-crashes'))}</div>`;
    return;
  }
  wrap.innerHTML = [...state.recentCrashes].reverse().slice(0, 12).map(c => `
    <div class="dash-crash-row">
      <span class="crash-severity sev-${c.severity.toLowerCase().replace(/ /g,'-')}" style="font-size:8px;padding:1px 5px">
        ${esc(c.severity.replace('PROBABLY_NOT_EXPLOITABLE','~SAFE').replace('PROBABLY_EXPLOITABLE','~EXPL'))}
      </span>
      <span class="dash-crash-type">${esc(c.error_type)}</span>
      <span class="dash-crash-job">— ${esc(c._jobName || c.job_id)}</span>
    </div>`).join('');
}

function renderServerChart() {
  const canvas = el('dash-server-canvas');
  if (!canvas) return;
  const h    = state.serverHistory;
  const isDark   = document.documentElement.dataset.theme === 'dark';
  const gridClr  = isDark ? 'rgba(255,255,255,.05)' : 'rgba(0,0,0,.06)';
  const tickClr  = isDark ? '#6E7681' : '#6B7280';
  const lblClr   = isDark ? '#C9D1D9' : '#1A2332';

  const labels  = h.map(() => '');
  const cpuData = h.map(s => +(s.cpu_percent || 0).toFixed(1));
  const ramData = h.map(s => s.ram_total_gb
    ? +((s.ram_used_gb / s.ram_total_gb) * 100).toFixed(1) : 0);

  if (_serverChart) {
    _serverChart.data.labels           = labels;
    _serverChart.data.datasets[0].data = cpuData;
    _serverChart.data.datasets[1].data = ramData;
    _serverChart.update('none');
    return;
  }

  _serverChart = new Chart(canvas.getContext('2d'), {
    type: 'line',
    options: {
      responsive: true, maintainAspectRatio: false, animation: false,
      elements: { point: { radius: 0 }, line: { tension: 0.3, borderWidth: 1.5 } },
      scales: {
        x: { display: false },
        y: {
          min: 0, max: 100,
          grid:  { color: gridClr },
          ticks: { color: tickClr, font: { size: 10 }, maxTicksLimit: 5,
                   callback: v => `${v}%` },
        },
      },
      plugins: {
        legend: {
          display: true,
          labels: { color: lblClr, font: { size: 11 }, boxWidth: 10, padding: 14 },
        },
      },
    },
    data: {
      labels,
      datasets: [
        { label: 'CPU', data: cpuData,
          borderColor: '#0098C3', backgroundColor: 'rgba(0,152,195,.07)', fill: true },
        { label: 'RAM', data: ramData,
          borderColor: '#10B981', backgroundColor: 'rgba(16,185,129,.07)', fill: true },
      ],
    },
  });
}

// ============================================================
// New Job Modal
// ============================================================
function openModal()  { el('modal-overlay').classList.add('open'); el('f-name').focus(); }
function closeModal() { el('modal-overlay').classList.remove('open'); }

function submitJob() {
  const sanitizers = [...document.querySelectorAll('.checkbox-grid input:checked')].map(i => i.value);
  const srcType    = document.querySelector('.source-tab.active').dataset.src;
  const job = {
    name:           el('f-name').value.trim()   || `job-${Date.now()}`,
    source_type:    srcType,
    source:         el('f-source').value.trim(),
    build_command:  el('f-build').value.trim(),
    target_binary:  el('f-binary').value.trim(),
    engine:         el('f-engine').value,
    duration:       parseInt(el('f-duration').value),
    parallel_cores: parseInt(el('f-cores').value) || 1,
    sanitizers,
    corpus_dir:     el('f-corpus').value.trim(),
    dict_file:      el('f-dict').value.trim(),
  };
  closeModal();
  if (CONFIG.demo) {
    simulateDemoJob(job);
  } else {
    fetch(`${CONFIG.apiBase}/jobs`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(job),
    }).catch(e => console.error('create job failed:', e));
  }
}

function simulateDemoJob(spec) {
  const newJob = {
    id: `j${Date.now()}`, name: spec.name, engine: spec.engine,
    status: 'building', crashes: 0, src: spec.source || spec.source_type,
  };
  state.jobs.push(newJob);
  state.logs[newJob.id]    = [];
  state.crashes[newJob.id] = [];
  state.chartData[newJob.id] = { labels: [], coverage: [], exec: [] };
  renderJobsList(); selectJob(newJob.id);

  const srcLabel = spec.source || 'local path';
  pushLog(newJob.id, { ts: now(), level: 'info', msg: `cloning source: ${srcLabel}` });
  setTimeout(() => {
    pushLog(newJob.id, { ts: now(), level: 'info', msg: `building with ${spec.engine} instrumentation…` });
    pushLog(newJob.id, { ts: now(), level: 'info', msg: `sanitizers: ${spec.sanitizers.join(', ')}` });
  }, 900);
  setTimeout(() => {
    pushLog(newJob.id, { ts: now(), level: 'info', msg: `compiling: afl-clang-fast -fsanitize=${spec.sanitizers.join(',')}…` });
  }, 2200);
  setTimeout(() => {
    pushLog(newJob.id, { ts: now(), level: 'info', msg: 'build successful' });
    pushLog(newJob.id, { ts: now(), level: 'info', msg: `starting ${spec.parallel_cores} core(s)…` });
    newJob.status = 'running';
    el('detail-dot').className = 'status-dot running';
    el('btn-stop').disabled = false;
    _demo[newJob.id] = {
      exec: 2500 + Math.random() * 1500, paths: 1, crashes: 0,
      corpus: 1, stability: 97, runtime: 0,
      bitmap: 0.1, edges: 50, cycles: 0, favs: 5,
    };
    renderJobsList();
  }, 4500);
}

// ============================================================
// Coverage
// ============================================================
function applyCoverage(jobId, data) {
  if (state.selectedId !== jobId) return;
  if (state.activeTab === 'coverage') renderCoverage(data);
  else state._lastCoverage = data;
}

function renderCoverage(data) {
  const body = el('coverage-body');
  if (!data || !data.levels || !Object.keys(data.levels).length) {
    body.innerHTML = `
      <div class="empty-state">
        <div style="margin-bottom:8px">No coverage data yet</div>
        <button class="btn btn-ghost btn-sm" id="btn-refresh-cov">Measure now</button>
      </div>`;
    el('btn-refresh-cov')?.addEventListener('click', requestCoverage);
    return;
  }

  const lvls = data.levels;
  let html = '<div class="cov-grid">';

  // Bitmap level (AFL++)
  if (lvls.bitmap) {
    const b = lvls.bitmap;
    const pct = b.edges_total ? (b.edges_found / b.edges_total * 100).toFixed(1) : b.bitmap_cvg;
    html += covCard('Bitmap Coverage', `${b.bitmap_cvg}%`, 'From AFL++ fuzzer_stats') +
            covCard('Edges Found', `${(b.edges_found||0).toLocaleString()} / ${(b.edges_total||0).toLocaleString()}`, `${pct}% of total edges`);
  }

  // Edge level (afl-showmap)
  if (lvls.edge) {
    const e = lvls.edge;
    html += covCard('Edge Coverage', `${e.pct}%`, `${e.edges_covered.toLocaleString()} / ${e.edges_total.toLocaleString()} edges (via afl-showmap)`);
  }

  // Source level (llvm-cov)
  if (lvls.source_llvm) {
    const s = lvls.source_llvm;
    if (s.lines)     html += covCard('Lines',     `${s.lines.percent?.toFixed(1) ?? '?'}%`,     `${s.lines.covered ?? '?'} / ${s.lines.count ?? '?'} lines`);
    if (s.functions) html += covCard('Functions', `${s.functions.percent?.toFixed(1) ?? '?'}%`,  `${s.functions.covered ?? '?'} / ${s.functions.count ?? '?'} functions`);
    if (s.branches)  html += covCard('Branches',  `${s.branches.percent?.toFixed(1) ?? '?'}%`,   `${s.branches.covered ?? '?'} / ${s.branches.count ?? '?'} branches`);
  }

  html += '</div>';
  html += `<div style="padding:10px 14px 6px"><button class="btn btn-ghost btn-sm" id="btn-refresh-cov">${esc(t('cov.remeasure'))}</button>`;
  if (lvls.source_llvm || lvls.edge) {
    html += ` <a class="btn btn-ghost btn-sm" href="/api/jobs/${state.selectedId}/coverage/html" target="_blank">${esc(t('cov.html-report'))}</a>`;
  }
  html += '</div>';
  body.innerHTML = html;
  el('btn-refresh-cov')?.addEventListener('click', requestCoverage);
}

function covCard(title, value, sub) {
  return `
    <div class="cov-card">
      <div class="cov-val">${esc(value)}</div>
      <div class="cov-title">${esc(title)}</div>
      <div class="cov-sub">${esc(sub)}</div>
    </div>`;
}

function requestCoverage() {
  const jid = state.selectedId;
  if (!jid) return;
  el('coverage-body').innerHTML = '<div class="empty-state">Measuring… (this may take a minute)</div>';
  sendWs({ type: 'get_coverage', job_id: jid });
}

// ============================================================
// Tabs
// ============================================================
function switchTab(name) {
  state.activeTab = name;
  document.querySelectorAll('.tab').forEach(t => t.classList.toggle('active', t.dataset.tab === name));
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.toggle('active', p.id === `tab-${name}`));
  if (name === 'logs')     renderLogs(state.selectedId);
  if (name === 'crashes')  renderCrashes();
  if (name === 'corpus')   loadCorpus(state.selectedId);
  if (name === 'coverage') {
    if (state._lastCoverage) renderCoverage(state._lastCoverage);
    else el('coverage-body').innerHTML = `
      <div class="empty-state">
        <div style="margin-bottom:8px">No coverage data yet</div>
        <button class="btn btn-ghost btn-sm" id="btn-refresh-cov">Measure now</button>
      </div>`;
    el('btn-refresh-cov')?.addEventListener('click', requestCoverage);
  }
}

// ============================================================
// Helpers
// ============================================================
const el    = id => document.getElementById(id);
const esc   = s  => String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
const rndHex = n => [...Array(n)].map(() => Math.floor(Math.random()*16).toString(16)).join('');
const pad6   = n => String(n).padStart(6, '0');
const now    = () => new Date().toLocaleTimeString('en', { hour12: false });
const setBadge = (text, live) => {
  const b = el('mode-badge');
  b.textContent = text;
  b.classList.toggle('live', live);
};
const fmtDuration = s => {
  s = Math.round(s);
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${sec}s`;
  return `${sec}s`;
};

// ============================================================
// Harness Library
// ============================================================
const _HARNESS_ENGINE = {
  llhttp:    { engine: 'libfuzzer', hint: 'Engine: libFuzzer' },
  libusb:    { engine: 'libfuzzer', hint: 'Engine: libFuzzer' },
  usbredir:  { engine: 'libfuzzer', hint: 'Engine: libFuzzer' },
  openssh:   { engine: 'libfuzzer', hint: 'Engine: libFuzzer' },
  openldap:  { engine: 'libfuzzer', hint: 'Engine: libFuzzer' },
  haproxy:   { engine: 'libfuzzer', hint: 'Engine: libFuzzer' },
  pycurl:    { engine: 'atheris',   hint: 'Engine: Atheris (Python)' },
  paramiko:  { engine: 'atheris',   hint: 'Engine: Atheris (Python)' },
};

async function openHarnesses() {
  el('harnesses-overlay').classList.add('open');
  const container = el('harnesses-list');
  container.innerHTML = '<span style="color:var(--text-2)">Loading…</span>';
  try {
    const list = await fetch('/api/harnesses').then(r => r.json());
    if (!list.length) {
      container.innerHTML = '<span style="color:var(--text-2)">No harnesses found.</span>';
      return;
    }
    container.innerHTML = list.map(h => {
      const meta   = _HARNESS_ENGINE[h.name] || {};
      const badge  = meta.engine === 'atheris'
        ? `<span class="severity-badge sev-low">Python / Atheris</span>`
        : `<span class="severity-badge sev-medium">C / libFuzzer</span>`;
      const links  = h.files.map(f =>
        `<a href="/api/harnesses/${h.name}/${f}" download
           style="color:var(--blue);text-decoration:none;font-family:var(--mono);font-size:12px">
           ↓ ${f}</a>`
      ).join('  ');
      return `
        <div style="background:var(--bg-2);border:1px solid var(--border);border-radius:8px;padding:14px 16px">
          <div style="display:flex;align-items:center;gap:10px;margin-bottom:8px">
            <strong style="font-size:14px">${h.name}</strong>
            ${badge}
            <span style="color:var(--text-2);font-size:12px">${meta.hint || ''}</span>
          </div>
          <div style="display:flex;flex-wrap:wrap;gap:12px;margin-bottom:6px">${links}</div>
          <div style="font-size:11px;color:var(--text-3)">
            Languages: ${h.langs.join(', ')}
          </div>
        </div>`;
    }).join('');
  } catch (e) {
    container.innerHTML = `<span style="color:var(--red)">Failed to load harnesses: ${e}</span>`;
  }
}

function closeHarnesses() {
  el('harnesses-overlay').classList.remove('open');
}

// ============================================================
// Notification Settings
// ============================================================
async function openSettings() {
  el('settings-overlay').classList.add('open');
  if (CONFIG.demo) return;
  try {
    const r = await fetch(`${CONFIG.apiBase}/notifications/config`);
    const cfg = await r.json();
    el('notif-enabled').checked      = cfg.enabled ?? false;
    el('notif-webhook-url').value    = cfg.webhook_url ?? '';
    el('notif-email-to').value       = cfg.email_to ?? '';
    el('notif-email-from').value     = cfg.email_from ?? '';
    el('notif-smtp-host').value      = cfg.smtp_host ?? '';
    el('notif-smtp-port').value      = cfg.smtp_port ?? 587;
    el('notif-smtp-user').value      = cfg.smtp_user ?? '';
    el('notif-smtp-tls').checked     = cfg.smtp_tls ?? true;
    (cfg.webhook_events ?? []).forEach(ev =>
      document.querySelectorAll(`.wh-event[value="${ev}"]`).forEach(c => c.checked = true));
    (cfg.email_events ?? []).forEach(ev =>
      document.querySelectorAll(`.em-event[value="${ev}"]`).forEach(c => c.checked = true));
  } catch {}
}

function closeSettings() {
  el('settings-overlay').classList.remove('open');
}

async function saveSettings() {
  const cfg = {
    enabled:         el('notif-enabled').checked,
    webhook_url:     el('notif-webhook-url').value.trim(),
    webhook_events:  [...document.querySelectorAll('.wh-event:checked')].map(c => c.value),
    email_to:        el('notif-email-to').value.trim(),
    email_from:      el('notif-email-from').value.trim(),
    smtp_host:       el('notif-smtp-host').value.trim(),
    smtp_port:       parseInt(el('notif-smtp-port').value) || 587,
    smtp_user:       el('notif-smtp-user').value.trim(),
    smtp_tls:        el('notif-smtp-tls').checked,
    email_events:    [...document.querySelectorAll('.em-event:checked')].map(c => c.value),
  };
  const pass = el('notif-smtp-pass').value;
  if (pass) cfg.smtp_pass = pass;
  if (!CONFIG.demo) {
    await fetch(`${CONFIG.apiBase}/notifications/config`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(cfg),
    });
  }
  closeSettings();
}

async function testChannel(channel) {
  const statusEl = el(`${channel === 'webhook' ? 'wh' : 'em'}-test-status`);
  statusEl.textContent = 'Sending…';
  try {
    const r = await fetch(`${CONFIG.apiBase}/notifications/test/${channel}`, { method: 'POST' });
    const d = await r.json();
    statusEl.textContent = d.sent ? '✓ Sent' : '✗ Failed';
    statusEl.style.color = d.sent ? 'var(--green)' : 'var(--red)';
  } catch {
    statusEl.textContent = '✗ Error';
    statusEl.style.color = 'var(--red)';
  }
  setTimeout(() => { statusEl.textContent = ''; }, 5000);
}

// ============================================================
// Boot
// ============================================================
document.addEventListener('DOMContentLoaded', async () => {

  // Apply saved theme & language
  applyTheme(state.theme);
  applyLang(state.lang);

  // Dashboard nav + refresh
  el('nav-dashboard')?.addEventListener('click', showDashboard);
  el('btn-dash-refresh')?.addEventListener('click', renderDashboard);

  // Theme toggle
  el('btn-theme').addEventListener('click', toggleTheme);

  // Language toggle
  document.querySelectorAll('.lang-btn').forEach(btn =>
    btn.addEventListener('click', () => applyLang(btn.dataset.lang)));

  // auto-detect backend
  try {
    const r = await fetch(`${CONFIG.apiBase}/jobs`, { signal: AbortSignal.timeout(1500) });
    CONFIG.demo = !r.ok;
  } catch { CONFIG.demo = true; }

  // new job modal
  el('btn-new-job').addEventListener('click', openModal);
  el('modal-close').addEventListener('click', closeModal);
  el('btn-cancel').addEventListener('click', closeModal);
  el('modal-overlay').addEventListener('click', e => { if (e.target === el('modal-overlay')) closeModal(); });
  el('btn-submit').addEventListener('click', submitJob);

  // crash modal
  el('crash-modal-close').addEventListener('click', () =>
    el('crash-modal-overlay').classList.remove('open'));
  el('crash-modal-overlay').addEventListener('click', e => {
    if (e.target === el('crash-modal-overlay')) el('crash-modal-overlay').classList.remove('open');
  });

  // source tabs
  document.querySelectorAll('.source-tab').forEach(tab => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.source-tab').forEach(t => t.classList.remove('active'));
      tab.classList.add('active');
      const isUpload = tab.dataset.src === 'upload';
      el('f-source').style.display  = isUpload ? 'none' : '';
      el('f-upload-area').style.display = isUpload ? '' : 'none';
      el('f-source').placeholder = {
        git: 'https://github.com/user/repo',
        path: '/opt/projects/my-target/',
        upload: '',
      }[tab.dataset.src];
      if (!isUpload) state._uploadedPath = null;
    });
  });

  // upload archive
  el('btn-browse-file').addEventListener('click', () => el('f-upload-file').click());
  el('f-upload-file').addEventListener('change', e => {
    const file = e.target.files[0];
    if (file) uploadArchive(file);
  });

  // log filters
  document.querySelectorAll('.log-filter').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.log-filter').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      state.logFilter = btn.dataset.filter;
      if (state.selectedId) renderLogs(state.selectedId);
    });
  });

  el('btn-clear-logs').addEventListener('click', () => {
    if (!state.selectedId) return;
    state.logs[state.selectedId] = [];
    el('log-viewer').innerHTML = '';
  });

  // job controls
  // download log / cleanup
  el('btn-download-log').addEventListener('click', downloadLog);
  el('btn-cleanup').addEventListener('click', cleanupJob);

  // corpus reload
  el('btn-reload-corpus').addEventListener('click', () => loadCorpus(state.selectedId));

  // SARIF export
  el('btn-export-sarif').addEventListener('click', exportSarif);

  el('btn-stop').addEventListener('click', () => {
    const job = state.jobs.find(j => j.id === state.selectedId);
    if (!job || job.status !== 'running') return;
    if (CONFIG.demo) {
      job.status = 'stopped';
      el('detail-dot').className = 'status-dot stopped';
      el('btn-stop').disabled = true;
      pushLog(job.id, { ts: now(), level: 'warn', msg: 'fuzzer stopped by user' });
      renderJobsList();
    } else {
      fetch(`${CONFIG.apiBase}/jobs/${job.id}/stop`, { method: 'POST' });
      sendWs({ type: 'stop_job', job_id: job.id });
    }
  });

  el('btn-delete').addEventListener('click', () => {
    if (!state.selectedId) return;
    if (CONFIG.demo) {
      state.jobs = state.jobs.filter(j => j.id !== state.selectedId);
    } else {
      fetch(`${CONFIG.apiBase}/jobs/${state.selectedId}`, { method: 'DELETE' });
    }
    state.selectedId = null;
    el('job-detail').style.display = 'none';
    el('empty-main').style.display = 'flex';
    renderJobsList();
  });

  // tabs
  document.querySelectorAll('.tab').forEach(tab =>
    tab.addEventListener('click', () => switchTab(tab.dataset.tab))
  );

  // stall dismiss
  el('stall-dismiss').addEventListener('click', () => el('stall-bar').style.display = 'none');

  // settings modal
  el('btn-harnesses').addEventListener('click', openHarnesses);
  el('harnesses-close').addEventListener('click', closeHarnesses);
  el('harnesses-overlay').addEventListener('click', e => { if (e.target === el('harnesses-overlay')) closeHarnesses(); });

  el('btn-settings').addEventListener('click', openSettings);
  el('settings-close').addEventListener('click', closeSettings);
  el('settings-cancel').addEventListener('click', closeSettings);
  el('settings-save').addEventListener('click', saveSettings);
  el('settings-overlay').addEventListener('click', e => { if (e.target === el('settings-overlay')) closeSettings(); });
  el('btn-test-webhook').addEventListener('click', () => testChannel('webhook'));
  el('btn-test-email').addEventListener('click',   () => testChannel('email'));

  // keyboard shortcuts
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') {
      closeModal();
      closeHarnesses();
      el('crash-modal-overlay').classList.remove('open');
    }
    if (e.key === 'n' && !el('modal-overlay').classList.contains('open')
        && document.activeElement.tagName !== 'INPUT') openModal();
  });

  startDataSource();
});
