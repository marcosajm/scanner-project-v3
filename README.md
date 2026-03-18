# Scanner-Daemon 🚀

Scanner de rede profissional com API JSON e dashboard web.

## 🚀 Instalação Rápida (1 comando)

```bash
curl -fsSL https://github.com/TEU_USUARIO/scanner-daemon/releases/latest/download/install.sh | bash
```

## 🛠️ Instalação Manual

```bash
git clone https://github.com/TEU_USUARIO/scanner-daemon.git
cd scanner-daemon
chmod +x install.sh
sudo ./install.sh
```

## ✅ Verificação

```bash
sudo systemctl status scanner-daemon
curl http://localhost:8080/scan/list
```

## 🌐 Acesso Web

- **API**: `http://localhost:8080`
- **Dashboard**: `http://scanner.local` (com NGINX)

## 📖 Licença
MIT - Uso educacional e auditoria autorizada apenas.