#!/bin/bash
# Scanner-Daemon Installer v1.0 - Cibersegurança Profissional

set -e  # Para em erro

# Cores para output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${GREEN}🚀 Scanner-Daemon Installer${NC}"
echo "====================================="

# 1. DETECTA DISTRO
if [[ -f /etc/os-release ]]; then
    . /etc/os-release
    DISTRO=$ID
    VERSION=$VERSION_ID
else
    echo -e "${RED}❌ Distro não suportada${NC}"
    exit 1
fi

echo -e "${YELLOW}📦 Detectado: $DISTRO $VERSION${NC}"

# 2. VERIFICA DEPENDÊNCIAS
echo -e "${YELLOW}🔍 Verificando dependências...${NC}"
case $DISTRO in
    ubuntu|debian)
        PKGS="build-essential git curl jq nmap nginx"
        sudo apt update
        sudo apt install -y $PKGS
        ;;
    fedora|rhel|centos)
        PKGS="gcc gcc-c++ make git curl jq nmap nginx"
        sudo dnf install -y $PKGS
        ;;
    arch)
        PKGS="base-devel git curl jq nmap nginx"
        sudo pacman -Syu --noconfirm $PKGS
        ;;
    *)
        echo -e "${RED}❌ Distro não suportada: $DISTRO${NC}"
        exit 1
        ;;
esac

# 3. COMPILA
echo -e "${YELLOW}🔨 Compilando scanner-daemon...${NC}"
make clean && make -j$(nproc)

# 4. INSTALA BINÁRIO
echo -e "${YELLOW}📂 Instalando binários...${NC}"
sudo mkdir -p /opt/scanner-daemon
sudo cp scanner-daemon /opt/scanner-daemon/
sudo chmod +x /opt/scanner-daemon/scanner-daemon
sudo ln -sf /opt/scanner-daemon/scanner-daemon /usr/local/bin/scanner-daemon

# 5. CONFIG WEB
echo -e "${YELLOW}🌐 Configurando servidor web...${NC}"
sudo mkdir -p /var/www/scanner
sudo cp -r *.html *.js *.css *.wasm /var/www/scanner/ 2>/dev/null || true
sudo cp index.html /var/www/scanner/ || true
sudo chown -R www-data:www-data /var/www/scanner
sudo chmod -R 755 /var/www/scanner

# 6. SYSTEMD SERVICE
echo -e "${YELLOW}⚙️  Criando serviço systemd...${NC}"
sudo tee /etc/systemd/system/scanner-daemon.service > /dev/null <<EOF
[Unit]
Description=Scanner Daemon API
After=network.target

[Service]
Type=simple
User=scanner
Group=scanner
WorkingDirectory=/opt/scanner-daemon
ExecStart=/usr/local/bin/scanner-daemon
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

# 7. USUÁRIO DEDICADO
sudo useradd -r -s /bin/false -d /opt/scanner-daemon scanner || true
sudo chown -R scanner:scanner /opt/scanner-daemon

# 8. NGINX REVERSE PROXY (OPCIONAL)
read -p "Instalar NGINX reverse proxy? (y/N): " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    sudo tee /etc/nginx/sites-available/scanner-daemon > /dev/null <<EOF
server {
    listen 80;
    server_name scanner.local;
    
    location / {
        root /var/www/scanner;
        index index.html;
        try_files \$uri \$uri/ /index.html;
    }
    
    location /scan {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
    }
}
EOF
    
    sudo ln -sf /etc/nginx/sites-available/scanner-daemon /etc/nginx/sites-enabled/
    sudo rm -f /etc/nginx/sites-enabled/default
    sudo systemctl enable nginx
    sudo systemctl restart nginx
fi

# 9. ATIVA SERVIÇO
echo -e "${YELLOW}▶️  Ativando serviços...${NC}"
sudo systemctl daemon-reload
sudo systemctl enable scanner-daemon
sudo systemctl start scanner-daemon

# 10. STATUS FINAL
echo -e "${GREEN}✅ INSTALAÇÃO CONCLUÍDA!${NC}"
echo ""
echo -e "${YELLOW}🌐 ACESSO:${NC}"
echo "  http://localhost:8080 (API)"
echo "  http://scanner.local (Web UI, se NGINX)"
echo ""
echo -e "${YELLOW}🔧 COMANDOS ÚTEIS:${NC}"
echo "  sudo systemctl status scanner-daemon"
echo "  sudo systemctl stop scanner-daemon"
echo "  sudo systemctl restart scanner-daemon"
echo ""
echo -e "${YELLOW}📄 LOGS:${NC}"
echo "  journalctl -u scanner-daemon -f"
echo ""
echo -e "${GREEN}🎉 Scanner-Daemon pronto para uso profissional!${NC}"