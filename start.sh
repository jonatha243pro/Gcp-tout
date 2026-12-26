#!/bin/bash
set -e
if [ "${#SSH_PASSWORD}" -lt 12 ]; then
    echo "[ERREUR] ajoute SSH_PASSWORD (12 caractères minimum) dans Cloud Run"
    exit 1
fi
id jonathan >/dev/null 2>&1 || useradd -m -s /bin/false jonathan
echo "jonathan:$SSH_PASSWORD" | chpasswd
ssh-keygen -A
mkdir -p /run/sshd

# ===== MESSAGE SERVEUR : écris entre les deux MSG =====
cat > /etc/ssh/banner.txt <<'MSG'
<h2><font color="#00FF00">JONATHAN VPN</font></h2>
<p><b>Connexion réussie ✅</b></p>
<p><i>Bonne navigation !</i></p>
<font color="#FFA500">Serveur : GCP</font><br>
MSG

cat > /etc/ssh/sshd_config.d/app.conf <<'CONF'
Port 2022
ListenAddress 127.0.0.1
PermitRootLogin no
AllowUsers jonathan
PasswordAuthentication yes
MaxAuthTries 3
Banner /etc/ssh/banner.txt
CONF

# ===== IDENTIFIANTS ET PATHS XRAY =====
cat > /tmp/xray.json <<'JSON'
{
  "log": {"loglevel": "warning"},
  "inbounds": [
    {"listen": "127.0.0.1", "port": 10001, "protocol": "trojan",
     "settings": {"clients": [{"password": "WDZJGEcYNjqEJsavjc2TTvbt"}]},
     "streamSettings": {"network": "ws", "wsSettings": {"path": "/JONATHAN_TROJAN"}}},
    {"listen": "127.0.0.1", "port": 10002, "protocol": "vless",
     "settings": {"clients": [{"id": "f1155c4d-717a-4a2b-8923-8ad12c27e87c"}], "decryption": "none"},
     "streamSettings": {"network": "ws", "wsSettings": {"path": "/JONATHAN_VLESS"}}},
    {"listen": "127.0.0.1", "port": 10003, "protocol": "vmess",
     "settings": {"clients": [{"id": "926941d5-cd1b-46c1-8377-19856ef748db"}]},
     "streamSettings": {"network": "ws", "wsSettings": {"path": "/JONATHAN_VMESS"}}}
  ],
  "outbounds": [{"protocol": "freedom"}, {"protocol": "blackhole", "tag": "block"}],
  "routing": {"domainStrategy": "IPOnDemand", "rules": [{"type": "field", "outboundTag": "block",
    "ip": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"]}]}
}
JSON

/usr/sbin/sshd -D -e &
xray run -c /tmp/xray.json &
node -r /app/extra.js /app/server.js &
wait -n
exit 1
