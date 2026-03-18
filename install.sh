#!/usr/bin/env bash
set -e

PREFIX="/opt/scanner-local"
BIN_DEST="/usr/local/bin"
SERVICE_FILE="/etc/systemd/system/scanner-daemon.service"

echo "Instalando em $PREFIX ..."

sudo mkdir -p "$PREFIX"
sudo cp -r web "$PREFIX/"

sudo cp bin/scanner-daemon "$BIN_DEST/"

# service systemd simples
sudo bash -c "cat > '$SERVICE_FILE' <<EOF
[Unit]
Description=Scanner daemon local
After=network.target

[Service]
ExecStart=$BIN_DEST/scanner-daemon
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF"

sudo systemctl daemon-reload
sudo systemctl enable scanner-daemon
sudo systemctl start scanner-daemon

echo "Instalação concluída."
echo "Abra o browser em: http://127.0.0.1:8000 (se usar servidor estático)"