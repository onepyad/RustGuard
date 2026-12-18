#!/usr/bin/env bash
set -euo pipefail

# RustGuard Central Management Server — Linux Installer (systemd)
# Downloads the latest rustguard-server-linux-x64.tar.gz release from GitHub
# (or installs a local binary if LOCAL_BIN is set or ./rustguard-server exists),
# verifies SHA-256, creates system user `rustguard`, and starts the systemd service.

REPO="${RUSTGUARD_REPO:-onepyad/RustGuard}"
BIN_DST="/usr/local/bin/rustguard-server"
DATA_DIR="/var/lib/rustguard"
CONF_DIR="/etc/rustguard"
ENV_FILE="${CONF_DIR}/server.env"
SERVICE_DST="/etc/systemd/system/rustguard-server.service"
LOCAL_BIN="${LOCAL_BIN:-}"

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Ошибка: запустите скрипт от имени root (sudo bash install-linux.sh)." >&2
  exit 1
fi

ARCH="$(uname -m)"
if [[ -z "${LOCAL_BIN}" && ! -f "./rustguard-server" && "${ARCH}" != "x86_64" ]]; then
  echo "Ошибка: готовая сборка доступна только для x86_64 (обнаружена: ${ARCH}). Соберите бинарник через cargo build --release --bin rustguard-server и задайте LOCAL_BIN." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

install_binary() {
  local src="$1"
  if systemctl is-active --quiet rustguard-server 2>/dev/null; then
    echo "Остановка работающей службы rustguard-server..."
    systemctl stop rustguard-server
  fi
  install -m 0755 "${src}" "${BIN_DST}"
  local geo_dir
  geo_dir="$(dirname -- "${src}")/geo"
  if [[ -f "${geo_dir}/user-country-ipv4.csv" && -f "${geo_dir}/user-country-ipv6.csv" ]]; then
    install -d -m 0755 /usr/local/share/rustguard
    install -m 0644 "${geo_dir}/user-country-ipv4.csv" "${geo_dir}/user-country-ipv6.csv" /usr/local/share/rustguard/
  fi
}

if [[ -n "${LOCAL_BIN}" ]]; then
  echo "Установка из локального файла: ${LOCAL_BIN}"
  install_binary "${LOCAL_BIN}"
elif [[ -f "./rustguard-server" ]]; then
  echo "Установка из локального файла: ./rustguard-server"
  install_binary "./rustguard-server"
else
  for cmd in curl tar sha256sum; do
    if ! command -v "${cmd}" >/dev/null 2>&1; then
      echo "Ошибка: требуется утилита '${cmd}'." >&2
      exit 1
    fi
  done

  API_URL="https://api.github.com/repos/${REPO}/releases/latest"
  echo "Поиск последнего релиза ${REPO}..."
  RELEASE_JSON="$(curl -fsSL -H 'Accept: application/vnd.github+json' "${API_URL}")"

  TAR_URL="$(printf '%s' "${RELEASE_JSON}" | grep -oE 'https://[^"]+rustguard-server-linux-x64\.tar\.gz' | head -n 1 || true)"
  SUM_URL="$(printf '%s' "${RELEASE_JSON}" | grep -oE 'https://[^"]+SHA256SUMS(\.txt)?' | head -n 1 || true)"

  if [[ -z "${TAR_URL}" ]]; then
    echo "Ошибка: не найден архив rustguard-server-linux-x64.tar.gz в последнем релизе ${REPO}." >&2
    exit 1
  fi

  TAR_FILE="${TMP_DIR}/rustguard-server-linux-x64.tar.gz"
  echo "Скачивание ${TAR_URL}..."
  curl -fsSL -o "${TAR_FILE}" "${TAR_URL}"

  if [[ -n "${SUM_URL}" ]]; then
    echo "Проверка контрольной суммы SHA-256..."
    curl -fsSL -o "${TMP_DIR}/SHA256SUMS" "${SUM_URL}"
    EXPECTED="$(grep 'rustguard-server-linux-x64\.tar\.gz' "${TMP_DIR}/SHA256SUMS" | awk '{print $1}' | head -n 1 || true)"
    if [[ -z "${EXPECTED}" ]]; then
      echo "Ошибка: запись для rustguard-server-linux-x64.tar.gz не найдена в SHA256SUMS." >&2
      exit 1
    fi
    (cd "${TMP_DIR}" && printf '%s  rustguard-server-linux-x64.tar.gz\n' "${EXPECTED}" | sha256sum -c -)
  else
    echo "Ошибка: файл SHA256SUMS отсутствует в релизе — установка прервана ради безопасности." >&2
    exit 1
  fi

  tar -xzf "${TAR_FILE}" -C "${TMP_DIR}"
  EXTRACTED="$(find "${TMP_DIR}" -maxdepth 2 -type f -name 'rustguard-server' | head -n 1 || true)"
  if [[ -z "${EXTRACTED}" ]]; then
    echo "Ошибка: бинарник rustguard-server не найден внутри архива." >&2
    exit 1
  fi
  install_binary "${EXTRACTED}"
fi

# Create dedicated unprivileged system user
if ! id -u rustguard >/dev/null 2>&1; then
  echo "Создание системного пользователя rustguard..."
  useradd --system --no-create-home --shell /usr/sbin/nologin rustguard
fi

install -d -m 0750 -o rustguard -g rustguard "${DATA_DIR}"
install -d -m 0750 -o root -g rustguard "${CONF_DIR}"

if [[ ! -f "${ENV_FILE}" ]]; then
  cat > "${ENV_FILE}" <<'EOF'
# Параметры запуска RustGuard Central Management Server
# По умолчанию сервер слушает локальный интерфейс для работы за Nginx/Caddy HTTPS.
RUSTGUARD_LISTEN=127.0.0.1:8080
RUSTGUARD_DB=/var/lib/rustguard/server.sqlite3
RUSTGUARD_ADMIN_USER=admin
# Укажите публичный HTTPS URL, чтобы команды установки Windows-агентов формировались автоматически:
# RUSTGUARD_PUBLIC_URL=https://guard.example.com
# Опционально задайте начальный пароль (иначе сгенерируется автоматически при первом запуске):
# RUSTGUARD_ADMIN_PASS=
EOF
  chown root:rustguard "${ENV_FILE}"
  chmod 0640 "${ENV_FILE}"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ -f "${SCRIPT_DIR}/rustguard-server.service" ]]; then
  install -m 0644 "${SCRIPT_DIR}/rustguard-server.service" "${SERVICE_DST}"
else
  cat > "${SERVICE_DST}" <<'EOF'
[Unit]
Description=RustGuard Central Management Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=rustguard
Group=rustguard
EnvironmentFile=-/etc/rustguard/server.env
ExecStart=/usr/local/bin/rustguard-server --db /var/lib/rustguard/server.sqlite3
WorkingDirectory=/var/lib/rustguard
Restart=always
RestartSec=3

# Hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
ReadWritePaths=/var/lib/rustguard
CapabilityBoundingSet=
AmbientCapabilities=

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "${SERVICE_DST}"
fi

systemctl daemon-reload
systemctl enable --now rustguard-server

echo ""
echo "RustGuard Server успешно установлен и запущен!"
echo "  Статус:   systemctl status rustguard-server"
echo "  Логи:     journalctl -u rustguard-server -n 40 --no-pager"
echo "  Настройки: ${ENV_FILE}"
echo "Если пароль не был задан в ${ENV_FILE}, посмотрите сгенерированный пароль администратора в journalctl."
