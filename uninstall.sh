#!/bin/bash
echo "🗑️  Desinstalando Scanner-Daemon..."

sudo systemctl stop scanner-daemon || true
sudo systemctl disable scanner-daemon || true
sudo rm -f /etc/systemd/system/scanner-daemon.service
sudo userdel scanner || true
sudo rm -rf /opt/scanner-daemon
sudo rm -f /usr/local/bin/scanner-daemon
sudo rm -rf /var/www/scanner
sudo rm -f /etc/nginx/sites-available/scanner-daemon
sudo rm -f /etc/nginx/sites-enabled/scanner-daemon

sudo systemctl daemon-reload
sudo nginx -t && sudo systemctl reload nginx || true

echo "✅ Desinstalação concluída!"