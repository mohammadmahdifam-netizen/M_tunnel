#!/bin/bash

CYAN='\033[0;36m'
GOLD='\033[1;33m'
GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m'
BOLD='\033[1m'

REPO="mohammadmahdifam-netizen/M_tunnel"
BIN_PATH="/usr/local/bin/mtunnel"
SERVICE_PATH="/etc/systemd/system/mtunnel.service"

clear
echo -e "${CYAN}"
cat << "EOF"
  __  __        _____                        _ 
 |  \/  |      |_   _|   _ _ __  _ __   ___| |
 | |\/| |        | || | | | '_ \| '_ \ / _ \ |
 | |  | |        | || |_| | | | | | | |  __/ |
 |_|  |_| _____  |_| \__,_|_| |_|_| |_|\___|_|
         |_____|                              
EOF
echo -e "${NC}"
echo -e "${GOLD}${BOLD}   پلتفرم یکپارچه مدیریت تانل (CP-Tunnel + Backhaul)${NC}"
echo -e "${CYAN}  ──────────────────────────────────────────────────${NC}\n"

if [ "$EUID" -ne 0 ]; then
  echo -e "${RED}✖ خطا: لطفاً اسکریپت را با دسترسی root اجرا کنید.${NC}"
  exit 1
fi

JOIN_ARG=""
PANEL_PORT="8080"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --join)
      JOIN_ARG="$2"
      shift 2
      ;;
    --port)
      PANEL_PORT="$2"
      shift 2
      ;;
    *)
      shift
      ;;
  esac
done

ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64)
    BINARY_NAME="mtunnel-linux-amd64"
    ;;
  aarch64|arm64)
    BINARY_NAME="mtunnel-linux-arm64"
    ;;
  *)
    echo -e "${RED}✖ معماری پردازنده ($ARCH) پشتیبانی نمی‌شود.${NC}"
    exit 1
    ;;
esac

echo -e "${CYAN}⏳ در حال بررسی پیش‌نیازها و دریافت آخرین نسخه M_tunnel...${NC}"

if ! command -v curl >/dev/null 2>&1; then
  apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq curl >/dev/null 2>&1
fi

systemctl stop mtunnel >/dev/null 2>&1

DOWNLOAD_URL="https://github.com/${REPO}/releases/latest/download/${BINARY_NAME}"
if ! curl -fsSL "$DOWNLOAD_URL" -o "$BIN_PATH"; then
  echo -e "${RED}✖ خطا در دانلود فایل اجرایی از گیت‌هاب. لطفاً اتصال اینترنت یا نسخه Release را بررسی کنید.${NC}"
  exit 1
fi

chmod +x "$BIN_PATH"
echo -e "${GREEN}✔ هسته M_tunnel با موفقیت دریافت شد.${NC}"

if [ -n "$JOIN_ARG" ]; then
  echo -e "${CYAN}🔗 در حال پیکربندی سرور به عنوان نود (Agent)...${NC}"
  "$BIN_PATH" --setup-join "$JOIN_ARG" >/dev/null 2>&1
  EXEC_CMD="$BIN_PATH"
else
  echo -e "${CYAN}⚙️ در حال پیکربندی پنل مرکزی روی پورت ${PANEL_PORT}...${NC}"
  EXEC_CMD="$BIN_PATH --port ${PANEL_PORT}"
fi

cat <<EOF > "$SERVICE_PATH"
[Unit]
Description=M_tunnel Core & Management Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${EXEC_CMD}
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload >/dev/null 2>&1
systemctl enable mtunnel >/dev/null 2>&1
systemctl restart mtunnel >/dev/null 2>&1

sleep 2

echo ""
echo -e "${CYAN}  ──────────────────────────────────────────────────${NC}"
if [ -n "$JOIN_ARG" ]; then
  echo -e "${GREEN}${BOLD}  ✔ اتصال سرور با موفقیت انجام شد!${NC}"
  echo -e "  وضعیت سرویس: ${GREEN}فعال و متصل به پنل مرکزی${NC}"
  echo -e "  اکنون می‌توانید از داخل وب‌پنل، تانل‌های CP-Tunnel یا Backhaul بسازید."
else
  echo -e "${GREEN}${BOLD}  ✔ نصب پنل M_tunnel با موفقیت به پایان رسید!${NC}\n"
  "$BIN_PATH" --info
fi
echo -e "${CYAN}  ──────────────────────────────────────────────────${NC}"
echo ""
