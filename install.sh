#!/usr/bin/env bash
set -e

REPO="mohammadmahdifam-netizen/M_tunnel"
ARCH=$(uname -m)

if [ "$ARCH" = "x86_64" ]; then
    BIN="supertunnel-linux-amd64"
elif [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then
    BIN="supertunnel-linux-arm64"
else
    echo "معماری سرور پشتیبانی نمی‌شود!"
    exit 1
fi

echo "در حال دانلود آخرین نسخه از گیت‌هاب..."
curl -fL "https://github.com/$REPO/releases/latest/download/$BIN" -o /usr/local/bin/supertunnel
chmod +x /usr/local/bin/supertunnel

if [ "$1" = "--join" ] && [ -n "$2" ]; then
    /usr/local/bin/supertunnel --join "$2" &
    sleep 2
    kill $! 2>/dev/null || true
fi

cat <<EOF > /etc/systemd/system/supertunnel.service
[Unit]
Description=SuperTunnel Service
After=network.target

[Service]
ExecStart=/usr/local/bin/supertunnel
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable supertunnel
systemctl restart supertunnel
sleep 2

echo "=========================================="
echo "✅ نصب با موفقیت انجام شد!"
/usr/local/bin/supertunnel --info
echo "=========================================="
