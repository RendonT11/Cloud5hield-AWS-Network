#!/bin/bash
set -e

dnf install -y python3

mkdir -p /opt/cloud5hield

cat > /opt/cloud5hield/index.html <<'HTML'
<h1>Cloud5hield</h1>
<p>Private Application Server: Online</p>
<p>Internal connection successful.</p>
HTML

cat > /etc/systemd/system/cloud5hield.service <<'SERVICE'
[Unit]
Description=Cloud5hield Private Application

[Service]
User=nobody
ExecStart=/usr/bin/python3 -m http.server 8080 --bind 0.0.0.0 --directory /opt/cloud5hield
Restart=always

[Install]
WantedBy=multi-user.target
SERVICE

systemctl daemon-reload
systemctl enable --now cloud5hield
