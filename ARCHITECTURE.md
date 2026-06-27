# FuzzPanel — Архитектура и устройство проекта

> Справочный документ. Читайте его перед изменением кода, чтобы понять как что работает.

---

## Что такое FuzzPanel

Веб-приложение для управления фаззингом. Пользователь задаёт Git-репозиторий или локальный путь, команду сборки, движок фаззера — и получает:

- Real-time метрики (exec/s, paths found, coverage) через WebSocket
- Автоматическую тиажировку крашей (afl-tmin → ASAN → stack hash → дедупликация)
- Corpus browser, SARIF-экспорт, регрессионное тестирование (verify fix)
- Dashboard с агрегированными данными по всем джобам

---

## Стек и зависимости

| Слой | Технология |
|------|-----------|
| Backend | Python 3.11+, FastAPI, uvicorn, asyncio |
| Frontend | Vanilla JS (ES2022), Chart.js 4.4, CSS custom properties |
| Связь | WebSocket (JSON-сообщения) + REST API |
| Фаззеры | AFL++ (afl-fuzz, afl-tmin, afl-cmin, afl-showmap), libFuzzer, Honggfuzz |
| Coverage | llvm-cov-15 / llvm-profdata-15, gcov / afl-cov |
| Python libs | `psutil`, `uvicorn`, `fastapi`, `python-multipart` |

---

## Файловая структура

```
/root/fuzzpanel/
│
├── main.py              # FastAPI приложение: все REST endpoints, WS endpoint, lifespan
├── hub.py               # WebSocket Hub (broadcast) + broadcast_server_stats loop
├── store.py             # Датаклассы Job и CrashReport; персистентность jobs/
├── notifications.py     # Webhook + email уведомления; config/notifications.json
│
├── engine/
│   ├── afl.py           # AFLRunner — основной движок (clone→build→fuzz→monitor→triage)
│   ├── libfuzzer.py     # LibFuzzerRunner — парсит stdout libFuzzer в реальном времени
│   ├── honggfuzz.py     # HonggfuzzRunner — парсит stderr-блоки honggfuzz
│   ├── ensemble.py      # EnsembleRunner — AFL++ + libFuzzer параллельно, corpus sync
│   ├── triage.py        # Пайплайн тиажировки: afl-tmin → ASAN парсинг → stack hash
│   └── coverage.py      # 3 уровня coverage: bitmap/edge (afl-showmap)/llvm-cov
│
├── frontend/
│   ├── index.html       # SPA, data-i18n атрибуты для EN/RU, все модалки
│   ├── app.js           # WS-клиент, state, TRANSLATIONS, applyLang(), applyTheme(),
│   │                    # Dashboard, Corpus browser, verifyCrash(), renderCrashes()
│   └── style.css        # OpenNebula-стиль: :root переменные + [data-theme="dark"],
│                        # sidebar #1C2B36, accent #0098C3
│
├── jobs/                # Данные джобов (создаётся при первом запуске)
│   └── <job_id>/
│       ├── job.json         # Персистентное состояние Job
│       ├── fuzz.log         # Лог фаззера (перенаправляется из stdout/stderr)
│       ├── src/             # Склонированный / скопированный исходный код
│       ├── output/          # AFL++ выходная директория (-o)
│       │   ├── master/      # fuzzer_stats, plot_data, queue/, crashes/
│       │   └── slave1/      # (если parallel_cores > 1)
│       ├── corpus/          # Начальный корпус (seed-файлы)
│       ├── corpus_min/      # Результат afl-cmin после остановки
│       ├── crash_reports/   # CrashReport JSON-файлы (один на уникальный краш)
│       ├── crashes_min/     # Минимизированные crash-файлы (результат afl-tmin)
│       └── artifacts/       # libFuzzer: crash-*, timeout-*, oom-* файлы
│
├── config/
│   └── notifications.json   # Конфиг webhook/email уведомлений
│
├── fuzzpanel.service    # systemd unit файл
├── ARCHITECTURE.md      # Этот документ
└── README.md            # Быстрый старт и деплой
```

---

## Потоки данных

### 1. Создание и запуск джоба

```
POST /api/jobs
      │
      ▼
main.py: create_job()
  ├── создаёт Job (dataclass) в памяти + jobs/<id>/job.json на диске
  ├── broadcast jobs_list через WS
  └── asyncio.create_task(_run_job(jid))
            │
            ▼
      _run_job(jid)  [coroutine в основном event loop]
        │
        ├── выбирает RunnerClass (AFL++/libFuzzer/Honggfuzz/Ensemble)
        └── await runner.run()
```

### 2. Жизненный цикл AFL++ runner (наиболее детально)

```
AFLRunner.run()
  │
  ├── _step_clone()
  │     git clone --depth 1 <source> jobs/<id>/src/
  │     (или cp -r <path>/. src/)
  │
  ├── _step_build()
  │     CC=afl-clang-fast CXX=afl-clang-fast++
  │     CFLAGS="-fsanitize=address,undefined -O1 -g"
  │     cd src/ && <build_command>
  │
  ├── _step_start_fuzzers()
  │     ├── _prepare_corpus() — corpus/ или corpus_min/ (если есть с прошлого сеанса)
  │     ├── _resolve_target() — ищет target_binary в src/, потом src/build/
  │     ├── master: afl-fuzz -M master -i corpus -o output -- ./target @@
  │     └── N-1 slave: afl-fuzz -S slave1 ... (со stagger 1s)
  │           Флаг AFL_AUTORESUME=1 — автоматическое возобновление после перезапуска
  │
  └── asyncio.gather(
        _monitor_stats(),   ─── каждые 2с читает output/master/fuzzer_stats
        _watch_crashes(),   ─── каждые 3с сканирует output/*/crashes/
        _wait_for_exit(),   ─── ждёт завершения всех процессов
      )
```

### 3. Мониторинг статистики (каждые 2 секунды)

```
_monitor_stats()
  │
  ├── читает output/master/fuzzer_stats (текстовый key: value формат)
  │     → job.exec_per_sec, paths_found, unique_crashes, edges_found, etc.
  │
  ├── _detect_stall() — проверяет 4 условия:
  │     • time_wo_finds >= 3600s  → "no new paths for Xs"
  │     • cycles_wo_finds >= 100  → "no new paths for N cycles"
  │     • exec/s упал на >30% (за 10 сэмплов) → "exec/s dropped X%"
  │     • stability < 75% (после 60s работы)  → "low stability: X%"
  │
  └── broadcast:
        job_stats     {exec_per_sec, paths_found, bitmap_cvg, ...}
        jobs_list     [{id, name, engine, status, crashes, src}, ...]
        stall_warning {reason: "..."} (если изменилось)
```

### 4. Обнаружение и тиажировка краша

```
_watch_crashes()  каждые 3с
  │
  ├── glob("output/*/crashes/id:*")
  ├── фильтрует уже виденные файлы (_known_crash_files set)
  └── asyncio.create_task(_triage_one(crash_file, target))
                │
                ▼
         triage_crash()  [engine/triage.py]
           │
           ├── 1. minimize_crash()
           │     afl-tmin -t 5000 -i crash_file -o crashes_min/min_... -- target @@
           │     timeout 120s; если afl-tmin недоступен — пропускает этот шаг
           │
           ├── 2. _run_for_asan(target, min_file)
           │     ./target min_file   [ASAN_OPTIONS=abort_on_error=0]
           │     захватывает stderr (ASAN output), timeout 30s
           │
           ├── 3. parse_asan_output(asan_stderr)
           │     regex:  ERROR: AddressSanitizer: heap-buffer-overflow → error_type
           │     regex:  SUMMARY: AddressSanitizer: ...                → summary
           │     regex:  #0 0x... in function_name                     → stack_frames[0..7]
           │
           │     severity_map:
           │       double-free                    → EXPLOITABLE
           │       heap-use-after-free/overflow   → PROBABLY_EXPLOITABLE
           │       stack-buffer-overflow          → PROBABLY_EXPLOITABLE
           │       null-dereference/stack-overflow→ PROBABLY_NOT_EXPLOITABLE
           │       SEGV (без уточнения)           → UNKNOWN
           │
           ├── 4. stack_hash(frames[:4])
           │     SHA256("func0|func1|func2|func3")[:16]
           │     если hash уже в known_hashes → return None (дубликат, пропускаем)
           │
           └── 5. CrashReport.save(workdir)
                 → jobs/<id>/crash_reports/<crash_id>.json
                 broadcast: crash_triaged {id, severity, error_type, summary, stack_frames, ...}
```

### 5. WebSocket — типы сообщений

**Server → Client:**

| type | данные | когда |
|------|--------|-------|
| `jobs_list` | `[{id, name, status, crashes, ...}]` | при изменении любого джоба |
| `job_stats` | `{exec_per_sec, paths_found, bitmap_cvg, ...}` | каждые 2с для running джоба |
| `log` | `{ts, level, msg}` | каждое событие фаззера (info/path/crash/warn) |
| `crash_triaged` | полный `CrashReport.to_dict()` | новый уникальный краш |
| `stall_warning` | `{reason}` | изменение состояния stall |
| `server_stats` | `{cpu_percent, ram_used_gb, disk_used_gb, load_1m}` | каждые 2с |
| `crashes_list` | `[CrashReport]` | в ответ на get_crashes |
| `plot_data` | `[{timestamp, paths_total, execs_per_sec, ...}]` | в ответ на get_plot_data |

**Client → Server:**

| type | действие |
|------|---------|
| `stop_job` | остановить runner (SIGTERM процессным группам) |
| `delete_job` | удалить из памяти (без удаления файлов с диска) |
| `get_crashes` | вернуть список крашей из crash_reports/ |
| `get_plot_data` | вернуть историю из plot_data CSV |
| `get_coverage` | запустить full_coverage_report (async) |

---

## REST API (полный список)

### Jobs

| Метод | URL | Описание |
|-------|-----|---------|
| GET | `/api/jobs` | Список всех джобов |
| POST | `/api/jobs` | Создать и запустить джоб |
| GET | `/api/jobs/{jid}` | Детали одного джоба |
| POST | `/api/jobs/{jid}/stop` | Остановить джоб |
| DELETE | `/api/jobs/{jid}` | Удалить джоб из памяти |
| GET | `/api/jobs/{jid}/crashes` | Список крашей |
| GET | `/api/jobs/{jid}/plot_data` | CSV данные для графиков |
| GET | `/api/jobs/{jid}/log` | Скачать fuzz.log |
| POST | `/api/jobs/{jid}/cleanup` | Truncate logs + удалить src/ |

### Crashes

| Метод | URL | Описание |
|-------|-----|---------|
| GET | `/api/jobs/{jid}/crashes/{crash_id}/download` | Скачать crash-файл |
| GET | `/api/jobs/{jid}/crashes/sarif` | Экспорт SARIF 2.1.0 |
| POST | `/api/jobs/{jid}/crashes/{crash_id}/verify` | Регресс-тест (verify fix) |

### Corpus

| Метод | URL | Описание |
|-------|-----|---------|
| GET | `/api/jobs/{jid}/corpus` | Список файлов (queue/minimized/seeds) |
| GET | `/api/jobs/{jid}/corpus/{dir}/{file}/download` | Скачать файл корпуса |
| DELETE | `/api/jobs/{jid}/corpus/{dir}/{file}` | Удалить файл корпуса |

### Coverage & прочее

| Метод | URL | Описание |
|-------|-----|---------|
| GET | `/api/jobs/{jid}/coverage` | Composite coverage report |
| GET | `/api/jobs/{jid}/coverage/html` | Serve HTML coverage report |
| GET | `/api/dashboard` | Агрегированные данные по всем джобам |
| POST | `/api/upload` | Загрузить .tar.gz/.tgz/.tar.bz2/.tar.xz/.zip архив |
| GET/POST | `/api/notifications/config` | Конфиг уведомлений |
| POST | `/api/notifications/test/{channel}` | Тест webhook или email |

---

## Движки фаззинга — различия

### AFL++ (`engine/afl.py`)

- **Компилятор:** `afl-clang-fast` / `afl-clang-fast++`
- **Передача входа:** файл (`@@` в аргументах команды)
- **Параллелизм:** 1 master (`-M master`) + N-1 slaves (`-S slave1`, `stagger 1s`)
- **Мониторинг:** читает `output/master/fuzzer_stats` (key: value) каждые 2с
- **Граф:** `output/master/plot_data` (CSV, 13 колонок)
- **После остановки:** запускает `afl-cmin` → `corpus_min/`
- **Краши:** `output/*/crashes/id:...,sig:NN,...`
- **Stall detection:** time_wo_finds / cycles_wo_finds / exec drop / stability

### libFuzzer (`engine/libfuzzer.py`)

- **Компилятор:** `clang -fsanitize=<san>,fuzzer-no-link`
- **Передача входа:** positional arg (файл)
- **Параллелизм:** `-jobs=N -workers=N` (N процессов)
- **Мониторинг:** парсит stdout в реальном времени regex'ом:
  `#N INITED/NEW/REDUCE cov: ft: corp: exec/s: rss:`
- **Краши:** `artifacts/crash-<sha1>`, `artifacts/timeout-*`, `artifacts/oom-*`

### Honggfuzz (`engine/honggfuzz.py`)

- **Компилятор:** `hfuzz-clang` / `hfuzz-clang++`
- **Передача входа:** `___FILE___` placeholder в аргументах
- **Параллелизм:** `-n <threads>` (встроенная многопоточность)
- **Мониторинг:** парсит stderr-блоки (разделённые `=====`/`-----`)
- **Краши:** файлы `SIGXXXX.PC.yyy.STACK.hash...` в `hfuzz_output/`

### Ensemble (`engine/ensemble.py`)

- AFL++ + libFuzzer запускаются **одновременно** через `asyncio.gather`
- Каждый получает `_clone_job()` — копию Job с отдельным `sub_<engine>/` workdir
- **Общий корпус:** `ensemble_corpus/`, оба движка стартуют из него
- **Corpus sync** каждые 5 минут (SYNC_INTERVAL=300):
  1. AFL++ queue → `afl-cmin` → `ensemble_corpus/` (или простое копирование без afl-cmin)
  2. libFuzzer corpus → `lf_target -merge=1` → `ensemble_corpus/`
- **Агрегированные stats** каждые 5с: `exec/s = afl + lf`, `crashes = afl + lf`
- Краши от обоих движков попадают в единый `crash_reports/`

---

## Персистентность и восстановление

### Что хранится на диске

- `jobs/<id>/job.json` — полное состояние Job (все поля dataclass, включая verify_status крашей)
- `jobs/<id>/crash_reports/<crash_id>.json` — каждый уникальный краш (CrashReport)
- `config/notifications.json` — настройки webhook/email

### При перезапуске сервера

`load_all_jobs()` в `store.py`:
1. Читает все `jobs/*/job.json`
2. Джобы со статусом `running` или `building` → помечает как `stopped`
3. Восстанавливает в `jobs` dict в памяти

AFL++ с флагом `AFL_AUTORESUME=1` возобновит фаззинг с того же места если `output/` не удалён — нужно только снова запустить джоб.

---

## Frontend: State и обновления UI

### Ключевые структуры в `state` (app.js)

```js
state = {
  jobs:          [],          // актуальный список из jobs_list WS-сообщений
  selectedId:    null,        // id открытого джоба
  jobStats:      {},          // { jid: {exec_per_sec, paths_found, ...} }
  logs:          {},          // { jid: [{ts, level, msg}] }  max 1000
  crashes:       {},          // { jid: [CrashReport] }
  corpus:        {},          // { jid: {dirs: [{label, count, files}]} }
  chartData:     {},          // { jid: {labels[], coverage[], exec[]} }
  charts:        {},          // { jid: {coverage: Chart, exec: Chart} }
  serverHistory: [],          // max 150 сэмплов (~5 min) для Dashboard чарта
  recentCrashes: [],          // max 30 крашей с _jobName для Dashboard
  isDashboard:   false,
  lang:   localStorage.fp-lang  ('en' | 'ru'),
  theme:  localStorage.fp-theme ('dark' | 'light'),
}
```

### Поток данных в UI

```
WS message → handleWsMessage()
  ├── jobs_list     → state.jobs; renderJobsList(); renderDashboard() если isDashboard
  ├── job_stats     → state.jobStats[jid]; applyJobStats() — обновляет метрики и графики
  ├── log           → pushLog(jid, entry) → append DOM или буферизация
  ├── crash_triaged → addCrash(jid); state.recentCrashes.push({..., _jobName})
  ├── stall_warning → showStallBar() / hideStallBar()
  ├── server_stats  → sidebar CPU/RAM/Disk; state.serverHistory.push(); renderServerChart()
  ├── crashes_list  → state.crashes[jid]; renderCrashes()
  └── plot_data     → seedChartFromHistory(jid, rows) — начальная заливка графиков
```

### Тема и локализация

- **Тема:** `document.documentElement.dataset.theme = 'dark'|'light'`
  CSS использует `[data-theme="dark"] { --bg: #0D1117; ... }` для переопределений
  Хранится в `localStorage.fp-theme`
- **i18n:** `data-i18n="key"` на HTML-элементах → `applyLang()` обходит DOM
  `TRANSLATIONS.en` и `TRANSLATIONS.ru` (~90 ключей каждый)
  `localStorage.fp-lang` хранит выбор

---

## Coverage: 3 уровня (`engine/coverage.py`)

| Уровень | Инструмент | Что нужно | Что возвращает |
|---------|-----------|-----------|----------------|
| **Bitmap** (L1) | AFL++ fuzzer_stats | всегда | `bitmap_cvg %`, `edges_found/total` |
| **Edge** (L2) | `afl-showmap -C` | afl-showmap | точный `edges_covered/total/pct` по всему корпусу |
| **Source LLVM** (L3a) | `llvm-cov` + `llvm-profdata` | target с `-fprofile-instr-generate` | `lines/functions/regions/branches %` |
| **Source gcov** (L3b) | `afl-cov` + lcov | target с `--coverage` + afl-cov | HTML-отчёт (lcov/genhtml) |

`GET /api/jobs/{jid}/coverage` запускает все доступные уровни параллельно:
```json
{
  "levels": {
    "bitmap":      {"edges_found": 2341, "edges_total": 65536, "bitmap_cvg": 3.57},
    "edge":        {"edges_covered": 2480, "edges_total": 65536, "pct": 3.79},
    "source_llvm": {"lines": {"count": 5000, "covered": 3200, "percent": 64.0}, ...}
  }
}
```

---

## Регрессионное тестирование / Verify Fix

### Endpoint

`POST /api/jobs/{jid}/crashes/{crash_id}/verify`
```json
{ "build_cmd": "make fuzz", "binary_path": "" }
```

### Алгоритм

1. Найти crash-файл: `output/*/crashes/<filename>` или `artifacts/<filename>`
2. Проверить что `jobs/<id>/src/` существует (cleanup не удалил)
3. Запустить `build_cmd` в `src/` с CC=clang -fsanitize=address (timeout 120s)
4. Найти бинарь: `src/<target_binary>` или rglob по имени файла
5. Запустить `./binary < crash_file` (stdin) с `ASAN_OPTIONS=detect_leaks=0:halt_on_error=1` (timeout 30s)
6. `exit code != 0` → `"still_crashes"` ; `exit 0` → `"fixed"`
7. Сохранить `verify_status` + `verify_output` в crash_report JSON

### Поля в CrashReport (store.py)

```python
verify_status: Optional[str] = None   # "fixed" | "still_crashes" | "error"
verify_output: str = ""               # последние 2KB вывода теста
```

---

## SARIF экспорт

`GET /api/jobs/{jid}/crashes/sarif` — SARIF 2.1.0 для GitHub Code Scanning.

Маппинг severity:
- `EXPLOITABLE` / `PROBABLY_EXPLOITABLE` → `"error"`
- `PROBABLY_NOT_EXPLOITABLE` → `"warning"`
- `UNKNOWN` → `"note"`

Каждый уникальный `error_type` — отдельный `rule`. Fingerprint: `stack_hash` (SHA256 первых 4 функций).

---

## Уведомления (`notifications.py`)

Конфиг: `config/notifications.json`

**Webhook** — `POST <url>` с JSON payload:
```json
{ "event": "crash_found", "job_id": "abc12345", "job_name": "libpng-fuzz",
  "detail": "heap-buffer-overflow [PROBABLY_EXPLOITABLE]: ...", "timestamp": 1719500000 }
```

**Email** — SMTP с STARTTLS.
Subject: `[FuzzPanel] Crash found: libpng-fuzz`

**События:**

| Константа | Когда |
|-----------|-------|
| `crash_found` | каждый новый уникальный краш после тиажировки |
| `stall_detected` | при обнаружении stall |
| `job_completed` | нормальное завершение |
| `job_failed` | runner упал с исключением |

---

## Что не реализовано (приоритеты)

| # | Фича | Критичность |
|---|------|------------|
| 1 | **Аутентификация** | Критично — без неё `build_command` даёт RCE любому с доступом к порту |
| 2 | **Лимит параллельных джобов** | Важно — без лимита N джобов положат RAM/CPU |
| 3 | **Resource limits (cgroups/ulimit)** | Важно — AFL++ может занять всю память |
| 4 | **HTTPS / nginx reverse proxy** | Важно для production |
| 5 | **CI webhook trigger** | `POST /api/webhook/github` — автозапуск при пуше |
| 6 | **GitHub Issue автосоздание** | При крэше создавать Issue с ASAN-выводом |
| 7 | **Job scheduling (cron)** | Ночной запуск по расписанию |
| 8 | **Mobile UI** | Sidebar не адаптивен под экраны < 768px |
