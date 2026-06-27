# FuzzPanel — руководство по развёртыванию

Веб-панель автоматизированного фаззинга. Поддерживает AFL++, libFuzzer,
Honggfuzz, Ensemble (AFL++ + libFuzzer), Go native fuzzer, Atheris (Python).
Real-time WebSocket метрики, автоматическая тиажировка крашей, регрессионное
тестирование, SARIF-экспорт, библиотека готовых харнесов.

---

## Требования к серверу

| Компонент | Минимум | Рекомендуется |
|-----------|---------|---------------|
| ОС | Ubuntu 22.04 / Debian 12 | Ubuntu 22.04 LTS |
| CPU | 2 ядра | 8+ ядер (по одному на воркер AFL++) |
| RAM | 4 GB | 16+ GB |
| Диск | 20 GB | 100+ GB (корпуса и краши растут) |
| Python | 3.10+ | 3.10+ |

**Обязательно: root или sudo.** AFL++ требует настройки `/proc/sys/kernel/core_pattern`.

---

## 1. Системные пакеты

```bash
apt-get update && apt-get install -y \
    # Python runtime
    python3 python3-pip python3-venv \
    # Базовые инструменты
    git curl wget build-essential \
    # Clang + LLVM (AFL++ и libFuzzer используют clang)
    clang llvm lld \
    llvm-dev \
    # AFL++
    afl++ \
    # Для сборки таргетов (autotools, cmake)
    autoconf automake libtool pkg-config cmake ninja-build \
    # Библиотеки для харнесов
    libssl-dev libusb-1.0-0-dev \
    # Покрытие (lcov для HTML-репортов)
    lcov
```

> **Проверить AFL++:**
> ```bash
> afl-fuzz -h 2>&1 | head -1
> # Ожидается: afl-fuzz++4.xx based on afl ...
> afl-clang-fast --version
> afl-tmin --version
> afl-cmin --version
> afl-showmap --version
> ```

> **Проверить clang/libFuzzer:**
> ```bash
> echo 'int main(){}' | clang -x c - -fsanitize=fuzzer -o /tmp/t && echo OK
> ```

---

## 2. Python-зависимости

```bash
pip3 install \
    fastapi \
    "uvicorn[standard]" \
    psutil \
    python-multipart \
    pydantic
```

Или через venv (рекомендуется для production):
```bash
python3 -m venv /opt/fuzzpanel-venv
source /opt/fuzzpanel-venv/bin/activate
pip install fastapi "uvicorn[standard]" psutil python-multipart pydantic

# Если нужен Atheris (Python-фаззинг):
pip install atheris
```

---

## 3. Опциональные движки

### Honggfuzz

```bash
apt-get install -y binutils-dev libunwind-dev libblocksruntime-dev
git clone https://github.com/google/honggfuzz /tmp/honggfuzz
make -C /tmp/honggfuzz -j$(nproc)
install -m 755 /tmp/honggfuzz/honggfuzz /usr/local/bin/
# Проверка:
honggfuzz --version
```

### Go (для golang.org/x/crypto, x/net, etcd, Alloy, Loki и т.д.)

```bash
# Вариант A: snap (рекомендуется, последняя версия)
snap install go --classic

# Вариант B: apt (может быть устаревшая версия)
apt-get install -y golang-go

# Проверка — нужен Go 1.18+:
go version
# go version go1.21.x linux/amd64
```

### Atheris (Python-фаззинг для pycurl, paramiko и т.д.)

```bash
# Требует clang и libFuzzer (уже установлены из шага 1)
pip3 install atheris

# Проверка:
python3 -c "import atheris; print('atheris OK')"
```

---

## 4. Скопировать проект

```bash
# Вариант A: rsync с текущего сервера
rsync -av \
    --exclude='jobs/' \
    --exclude='__pycache__' \
    --exclude='*.pyc' \
    root@<source-server>:/root/fuzzpanel/ \
    /opt/fuzzpanel/

# Вариант B: git clone (если репозиторий доступен)
git clone <repo-url> /opt/fuzzpanel
```

### Структура проекта

```
/opt/fuzzpanel/
├── main.py              # FastAPI сервер, REST API
├── store.py             # Job + CrashReport dataclasses, персистентность
├── hub.py               # WebSocket broadcast hub
├── notifications.py     # Webhook + SMTP уведомления
├── engine/
│   ├── afl.py           # AFL++ runner (clone → build → fuzz → triage)
│   ├── libfuzzer.py     # libFuzzer runner
│   ├── honggfuzz.py     # Honggfuzz runner
│   ├── ensemble.py      # AFL++ + libFuzzer параллельно
│   ├── gofuzz.py        # Go native fuzzer (go test -fuzz)
│   ├── atheris.py       # Atheris Python fuzzer
│   ├── triage.py        # afl-tmin + ASAN стек → CrashReport
│   └── coverage.py      # bitmap / afl-showmap / llvm-cov
├── frontend/
│   ├── index.html       # SPA-интерфейс
│   ├── app.js           # Frontend логика
│   └── style.css        # Стили
├── harnesses/           # Готовые харнесы для популярных целей
│   ├── llhttp/harness.c
│   ├── libusb/harness.c
│   ├── usbredir/harness.c
│   ├── openssh/harness_keys.c
│   ├── openldap/harness_ber.c
│   ├── haproxy/harness_http.c
│   ├── pycurl/harness.py
│   └── paramiko/harness.py
├── config/              # notifications.json (создаётся автоматически)
├── jobs/                # Данные джобов (создаётся автоматически)
├── fuzzpanel.service    # systemd unit
└── README.md
```

---

## 5. Настройка системы для AFL++

AFL++ требует нескольких системных настроек. Без них он запустится, но выдаст предупреждения или упадёт.

```bash
# Отключить CPU frequency scaling (AFL++ проверяет это)
echo performance | tee /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor 2>/dev/null || true

# Core dumps: AFL++ нужен /tmp/core или отключение апстрим-обработчика
echo core > /proc/sys/kernel/core_pattern

# Сделать постоянным (через /etc/sysctl.conf):
echo 'kernel.core_pattern=core' >> /etc/sysctl.conf

# Лимит файловых дескрипторов (для больших корпусов)
ulimit -n 65536
echo '* soft nofile 65536' >> /etc/security/limits.conf
echo '* hard nofile 65536' >> /etc/security/limits.conf
```

> **Замечание:** FuzzPanel устанавливает `AFL_SKIP_CPUFREQ=1` автоматически, поэтому
> предупреждение о CPU scaling не блокирует запуск — но производительность будет ниже
> без настройки governor.

---

## 6. Проверочный запуск (вручную)

```bash
cd /opt/fuzzpanel
python3 main.py --host 0.0.0.0 --port 8000
```

Открыть в браузере: `http://<server-ip>:8000/`

Убедиться что нет ошибок импорта в терминале. Если `psutil` не найден —
`pip3 install psutil`. Если `fastapi` не найден — повторить шаг 2.

---

## 7. Systemd (production)

```bash
# Если проект не в /root/fuzzpanel — отредактировать пути:
nano /opt/fuzzpanel/fuzzpanel.service
# Поменять WorkingDirectory и путь к main.py

cp /opt/fuzzpanel/fuzzpanel.service /etc/systemd/system/

systemctl daemon-reload
systemctl enable fuzzpanel
systemctl start fuzzpanel

# Статус и логи:
systemctl status fuzzpanel
journalctl -u fuzzpanel -f
```

Содержимое `fuzzpanel.service`:
```ini
[Unit]
Description=FuzzPanel — Web-based fuzzing control panel
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/root/fuzzpanel
ExecStart=/usr/bin/python3 /root/fuzzpanel/main.py --host 0.0.0.0 --port 8000
Restart=on-failure
RestartSec=5
StandardOutput=journal
StandardError=journal
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

Если Python в venv:
```ini
ExecStart=/opt/fuzzpanel-venv/bin/python /opt/fuzzpanel/main.py --host 0.0.0.0 --port 8000
```

---

## 8. Nginx reverse proxy (рекомендуется)

```bash
apt-get install -y nginx

cat > /etc/nginx/sites-available/fuzzpanel << 'EOF'
server {
    listen 80;
    server_name fuzz.example.com;

    # Максимальный размер загружаемых корпусов
    client_max_body_size 500M;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;

        # WebSocket upgrade — обязательно для real-time метрик
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";

        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;

        # Долгие WebSocket соединения не должны таймаутиться
        proxy_read_timeout 86400;
        proxy_send_timeout 86400;
    }
}
EOF

ln -s /etc/nginx/sites-available/fuzzpanel /etc/nginx/sites-enabled/
nginx -t && systemctl reload nginx
```

```bash
# HTTPS через Let's Encrypt:
apt-get install -y certbot python3-certbot-nginx
certbot --nginx -d fuzz.example.com
```

---

## 9. Файрволл

```bash
# UFW
ufw allow 22/tcp      # SSH
ufw allow 8000/tcp    # FuzzPanel напрямую (если без nginx)
ufw allow 80/tcp      # HTTP (если через nginx)
ufw allow 443/tcp     # HTTPS (если через nginx)
ufw enable

# iptables (альтернатива)
iptables -A INPUT -p tcp --dport 8000 -j ACCEPT
```

> **Предупреждение по безопасности:** FuzzPanel не имеет аутентификации.
> Открытый порт 8000 в интернет = возможность выполнить произвольный код через
> поле `build_command`. Используйте nginx + IP whitelist или VPN.

---

## 10. Полный скрипт установки (копируй и запускай)

```bash
#!/bin/bash
set -e

echo "=== 1/7 Системные пакеты ==="
apt-get update -qq
apt-get install -y \
    python3 python3-pip python3-venv \
    git curl wget build-essential \
    clang llvm lld llvm-dev \
    afl++ \
    autoconf automake libtool pkg-config cmake ninja-build \
    libssl-dev libusb-1.0-0-dev \
    lcov nginx

echo "=== 2/7 Python зависимости ==="
pip3 install fastapi "uvicorn[standard]" psutil python-multipart pydantic

echo "=== 3/7 Скопировать проект ==="
# ЗАМЕНИТЕ НА СВОЙ АДРЕС ИЛИ git clone:
rsync -av --exclude='jobs/' --exclude='__pycache__' \
    root@SOURCE_SERVER:/root/fuzzpanel/ /root/fuzzpanel/

echo "=== 4/7 Системные настройки AFL++ ==="
echo core > /proc/sys/kernel/core_pattern
echo 'kernel.core_pattern=core' >> /etc/sysctl.conf
ulimit -n 65536

echo "=== 5/7 Systemd ==="
cp /root/fuzzpanel/fuzzpanel.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable fuzzpanel
systemctl start fuzzpanel

echo "=== 6/7 Nginx ==="
cat > /etc/nginx/sites-available/fuzzpanel << 'NGINX'
server {
    listen 80;
    server_name _;
    client_max_body_size 500M;
    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_read_timeout 86400;
    }
}
NGINX
ln -sf /etc/nginx/sites-available/fuzzpanel /etc/nginx/sites-enabled/fuzzpanel
rm -f /etc/nginx/sites-enabled/default
nginx -t && systemctl reload nginx

echo "=== 7/7 Готово ==="
systemctl status fuzzpanel --no-pager
echo ""
echo "Открыть: http://$(hostname -I | awk '{print $1}')/"
```

---

## 11. Установка Go (для Go-таргетов)

Нужен для: `golang.org/x/crypto`, `golang.org/x/net`, `github.com/pkg/sftp`,
`etcd`, `Grafana Alloy`, `Loki` и любых других Go-проектов.

```bash
# Способ 1: snap (рекомендуется, последняя версия)
snap install go --classic
echo 'export PATH=$PATH:/snap/bin' >> /etc/environment
source /etc/environment

# Способ 2: скачать напрямую
wget https://go.dev/dl/go1.22.linux-amd64.tar.gz
rm -rf /usr/local/go
tar -C /usr/local -xzf go1.22.linux-amd64.tar.gz
echo 'export PATH=$PATH:/usr/local/go/bin' >> /etc/environment
source /etc/environment

# Проверка (нужен 1.18+ для go test -fuzz):
go version
```

---

## 12. Установка Atheris (для Python-таргетов)

Нужен для: `pycurl`, `paramiko`, любых Python-библиотек.

```bash
# Atheris собирается с clang — убедиться что он установлен:
clang --version

# Установить:
pip3 install atheris

# Проверка:
python3 -c "import atheris; print('atheris', atheris.__version__)"
```

Если `pip install atheris` падает с ошибкой сборки:
```bash
# Нужны заголовки LLVM:
apt-get install -y llvm-dev clang
pip3 install atheris --no-binary :all:
```

---

## 13. Установка Honggfuzz (опционально)

```bash
apt-get install -y binutils-dev libunwind-dev libblocksruntime-dev
git clone --depth 1 https://github.com/google/honggfuzz /tmp/hfuzz
make -C /tmp/hfuzz -j$(nproc)
install -m 755 /tmp/hfuzz/honggfuzz /usr/local/bin/
install -m 755 /tmp/hfuzz/hfuzz-clang /usr/local/bin/
install -m 755 /tmp/hfuzz/hfuzz-clang++ /usr/local/bin/
honggfuzz --version
```

---

## 14. Первый джоб: быстрый тест

Чтобы убедиться что всё работает — запусти простой AFL++ джоб на libxml2:

| Поле | Значение |
|------|----------|
| Name | `libxml2-test` |
| Source | `https://gitlab.gnome.org/GNOME/libxml2.git` |
| Engine | `AFL++` |
| Build Command | `autoreconf -i && ./configure --disable-shared && make -j$(nproc)` |
| Fuzz Target Binary | `xmllint` |
| Sanitizers | `address` |
| Duration | `300` (5 минут) |

После клика "Start Fuzzing":
1. В логах должны появиться строки `[CLONE]`, затем `[BUILD]`
2. Через ~2 минуты статус изменится на `running`
3. В колонке `exec/s` появятся числа — фаззинг идёт

---

## 15. Настройки для каждого движка

### AFL++ — что нужно в полях

| Поле | Описание |
|------|----------|
| **Build Command** | Компилирует проект. `afl-clang-fast` и `AFL_USE_ASAN=1` выставляются автоматически |
| **Fuzz Target Binary** | Путь к бинарю относительно корня репо. Движок сам ищет в `fuzz/`, `build/` и т.д. |
| **Sanitizers** | `address` (рекомендуется). `-m none` выставляется автоматически |
| **Dict File** | Путь к словарю `.dict` для AFL++ (опционально) |

### libFuzzer — что нужно

| Поле | Описание |
|------|----------|
| **Build Command** | Должен собирать харнес с `LLVMFuzzerTestOneInput`. `CFLAGS=-fsanitize=address,fuzzer-no-link` выставляется автоматически |
| **Fuzz Target Binary** | Скомпилированный бинарь харнеса |

### Go — что нужно

| Поле | Описание |
|------|----------|
| **Build Command** | `go mod download` или пусто (делается автоматически) |
| **Fuzz Target Binary** | Имя Go функции и пакет: `FuzzParse ./parser` или просто `FuzzParse` |

После клонирования движок автоматически найдёт все `func FuzzXxx` в `*_test.go` и покажет их в логах.

### Atheris — что нужно

| Поле | Описание |
|------|----------|
| **Build Command** | `pip install -e . atheris` или `pip install -r requirements.txt atheris` |
| **Fuzz Target Binary** | Путь к `.py` файлу харнеса, или имя папки из `harnesses/` (например `pycurl`) |

Встроенные харнесы (скачать кнопкой `↓ Harnesses` в шапке): `pycurl`, `paramiko`.

---

## 16. Таблица: какие таргеты работают из коробки

| Цель | Движок | Что нужно дополнительно |
|------|--------|-------------------------|
| **libxml2** | AFL++ или libFuzzer | ничего |
| **OpenSSL 3.x** | libFuzzer | ничего (24 встроенных харнеса) |
| **curl** | libFuzzer | ничего |
| **nghttp2** | libFuzzer | ничего |
| **nghttp3** | libFuzzer | ничего |
| **ngtcp2** | libFuzzer | ничего |
| **mit-krb5** | libFuzzer | ничего |
| **libvirt** | libFuzzer | `apt-get install libxml2-dev` |
| **QEMU** | libFuzzer | `apt-get install libfdt-dev libpixman-1-dev libglib2.0-dev`; сборка 30-60 мин |
| **usbutils (lsusb)** | AFL++ | ничего |
| **golang.org/x/crypto** | Go | Go 1.18+ |
| **golang.org/x/net** | Go | Go 1.18+ |
| **github.com/pkg/sftp** | Go | Go 1.18+ |
| **etcd** | Go | Go 1.18+ |
| **Grafana Alloy** | Go | Go 1.18+ |
| **Loki** | Go | Go 1.18+ |
| **pycurl** | Atheris | `pip install atheris pycurl` + встроенный харнес |
| **paramiko** | Atheris | `pip install atheris paramiko cryptography` + встроенный харнес |
| **llhttp** | libFuzzer | взять `harnesses/llhttp/harness.c` из панели |
| **libusb** | libFuzzer | взять `harnesses/libusb/harness.c` из панели |
| **usbredir** | libFuzzer | взять `harnesses/usbredir/harness.c` из панели |
| **openssh (ключи)** | libFuzzer | взять `harnesses/openssh/harness_keys.c` из панели |
| **openldap (BER)** | libFuzzer | взять `harnesses/openldap/harness_ber.c` из панели |
| **haproxy (HTTP)** | libFuzzer | взять `harnesses/haproxy/harness_http.c` из панели |
| **OpenSSH sshd** | ❌ | сетевой демон — требует preeny/libdesock |
| **OpenLDAP slapd** | ❌ | сетевой демон |
| **HAProxy TCP** | ❌ | сетевой демон |
| **PAM** | ❌ | системная интеграция |
| **OpenNebula Sunstone** | ❌ | Ruby web app |

---

## 17. Харнес-библиотека (Harness Library)

В шапке интерфейса — кнопка **`↓ Harnesses`**. Открывает список готовых харнесов с кнопками скачивания. Скачанный файл нужно положить в корень репозитория перед сборкой.

API для скачивания напрямую:
```bash
# Список всех харнесов
curl http://localhost:8000/api/harnesses

# Скачать конкретный файл
curl -O http://localhost:8000/api/harnesses/llhttp/harness.c
curl -O http://localhost:8000/api/harnesses/pycurl/harness.py
```

---

## 18. Регрессионное тестирование (Verify Fix)

Когда разработчик говорит "мы починили краш":

1. Открыть деталь краша → кнопка **✓ Verify fix**
2. Ввести команду сборки (или оставить ту что у джоба)
3. Нажать **Run** — система пересоберёт и запустит с оригинальным crash-файлом
4. Результат: **Fixed ✓** или **Still crashes ✗**

> Требование: `jobs/<id>/src/` должен существовать. После Cleanup — указать другой путь в build_cmd.

---

## 19. SARIF для GitHub Code Scanning

```bash
# Скачать SARIF
curl http://localhost:8000/api/jobs/<job_id>/crashes/sarif -o crashes.sarif

# Загрузить в GitHub
gh code-scanning upload-analysis \
    --sarif crashes.sarif \
    --ref refs/heads/main \
    --repo owner/repo
```

Или в интерфейсе: вкладка **Crashes** → кнопка **↓ SARIF**.

---

## 20. Управление данными

```bash
# Размер всех джобов
du -sh /root/fuzzpanel/jobs/*

# Очистить конкретный джоб (через API)
curl -X POST http://localhost:8000/api/jobs/<job_id>/cleanup

# Бэкап без исходников (src/ можно переклонировать)
tar -czf fuzzpanel-backup-$(date +%Y%m%d).tar.gz \
    --exclude='jobs/*/src' \
    --exclude='jobs/*/output' \
    /root/fuzzpanel/jobs/ \
    /root/fuzzpanel/config/
```

---

## 21. Диагностика

```bash
# Статус сервиса
systemctl status fuzzpanel

# Логи (последние 50 строк)
journalctl -u fuzzpanel -n 50 --no-pager

# Порт занят?
ss -tlnp | grep 8000

# API отвечает?
curl -s http://localhost:8000/api/dashboard | python3 -m json.tool | head -20

# AFL++ доступен?
which afl-fuzz afl-clang-fast afl-tmin afl-cmin afl-showmap

# Clang с libFuzzer?
echo 'int main(){}' | clang -x c - -fsanitize=fuzzer -o /tmp/t && echo "libFuzzer OK"

# Go установлен?
go version

# Atheris установлен?
python3 -c "import atheris; print('OK')"

# Перезапустить
systemctl restart fuzzpanel
```

### Типичные ошибки

| Ошибка | Причина | Решение |
|--------|---------|---------|
| `afl-fuzz: error: can't open input directory` | Корпус пустой | FuzzPanel создаёт seed автоматически — игнорируй |
| `PROGRAM ABORT: AFL++ was built without AFL_USE_ASAN` | Старый AFL++ | `apt-get install afl++` (нужен 4.x) |
| `target binary not found` | Сборка упала или путь неверный | Посмотри `[BUILD]` строки в логе джоба, исправь Build Command |
| `go: command not found` | Go не установлен | Шаг 11 |
| `ModuleNotFoundError: No module named 'atheris'` | Atheris не установлен | `pip3 install atheris` |
| WebSocket не подключается через nginx | Нет `Upgrade` хедера | Добавить `proxy_set_header Upgrade $http_upgrade` в nginx.conf |
| `ASAN: DEADLYSIGNAL` в логах | Нормально — это краш | ASAN нашёл баг |
| Сервер зависает при большом корпусе | Много файловых дескрипторов | `ulimit -n 65536` и `LimitNOFILE=65536` в service файле |
