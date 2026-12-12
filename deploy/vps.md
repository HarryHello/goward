# Goward VPS 部署

以下步骤以 Ubuntu 24.04 LTS 和 systemd 为例。管理页使用 `https://relay.example.com`。每条转发通道使用同一域名和系统分配的 TCP 或 UDP 端口。

## 1. 配置域名和防火墙

把 `relay.example.com` 的 A 记录指向 VPS 公网 IPv4。有可用的公网 IPv6 时再添加 AAAA。转发客户端需要直连 VPS，因此该记录应直接解析到 VPS。

在云安全组以及主机防火墙中放行实际使用的 SSH 端口、`80/tcp` 和 `443/tcp`，再按需放行转发端口和协议。模板的端口池为 `30000–30019`。例如给 TCP 和 UDP 都启用整段时，UFW 规则分别为 `sudo ufw allow 30000:30019/tcp` 和 `sudo ufw allow 30000:30019/udp`。`8080` 和 `18080` 保持仅回环访问。开启 UFW 前先确认 SSH 已放行。 [Ubuntu 防火墙文档](https://ubuntu.com/server/docs/how-to/security/firewalls/)

## 2. 编译并上传

也可以从 GitHub Actions 的「Build binaries」下载对应的 Linux 构建产物。把解压得到的 `relay` 保存为 `/tmp/relay-linux`，然后从下面的 `ssh` 和 `scp` 命令继续。

在有 Go 的电脑上，从项目根目录执行。VPS 的 `uname -m` 为 `x86_64` 时用 `amd64`，为 `aarch64` 时用 `arm64`。

```sh
vps=ubuntu@VPS_IP
vps_arch=amd64
CGO_ENABLED=0 GOOS=linux GOARCH="$vps_arch" go build -o /tmp/relay-linux ./cmd/relay
ssh "$vps" 'mkdir -p ~/goward-deploy'
scp /tmp/relay-linux config.example.production.json deploy/gost.json \
  deploy/relay.service deploy/gost-relay.service deploy/openresty-forward.conf \
  "$vps:~/goward-deploy/"
```

## 3. 在 VPS 上首次安装

登录 VPS 并进入 `~/goward-deploy`。在下列命令中使用与 VPS 匹配的 `vps_arch`。 [GOST 3.3.3 发布文件](https://github.com/go-gost/gost/releases/tag/v3.3.3)

```sh
cd ~/goward-deploy
sudo apt update
sudo apt install nginx certbot curl python3

vps_arch=amd64
archive="gost_3.3.3_linux_${vps_arch}.tar.gz"
release=https://github.com/go-gost/gost/releases/download/v3.3.3
curl -fLO "$release/checksums.txt" && curl -fLO "$release/$archive" &&
  awk -v file="$archive" '$2 == file' checksums.txt | sha256sum -c - &&
  tar -xzf "$archive" && sudo install -m 0755 gost /usr/local/bin/gost
sudo install -m 0755 relay-linux /usr/local/bin/relay

sudo useradd --system --user-group --home-dir /var/lib/relay --shell /usr/sbin/nologin relay
sudo install -d -o relay -g relay -m 0750 /var/lib/relay
sudo install -d -o root -g relay -m 0750 /etc/relay
sudo install -o root -g relay -m 0640 config.example.production.json /etc/relay/config.json
sudo install -o root -g relay -m 0640 gost.json /etc/relay/gost.json
sudo install -m 0600 /dev/null /etc/relay/relay.env
```

将下面的域名和 IP 换成你的实际值。同一组随机凭据会写入 GOST 配置和 Goward 的环境文件。修改初始端口池可以编辑 `/etc/relay/config.json` 的 `port_min` 和 `port_max`。初始化后在管理页的「账号管理」修改端口池。

```sh
relay_domain=relay.example.com
relay_ipv4=203.0.113.10
relay_ipv6=''  # 有公网 IPv6 时填写

sudo python3 - "$relay_domain" "$relay_ipv4" "$relay_ipv6" <<'PY'
import json
import secrets
import sys
from pathlib import Path

directory = Path('/etc/relay')
config_path = directory / 'config.json'
config = json.loads(config_path.read_text())
config['public_host'] = sys.argv[1]
config['self_ips'] = [address for address in sys.argv[2:] if address]
config_path.write_text(json.dumps(config, indent=2) + '\n')

username = 'relay-' + secrets.token_hex(8)
password = secrets.token_hex(32)
gost_path = directory / 'gost.json'
gost = json.loads(gost_path.read_text())
gost['api']['auth'] = {'username': username, 'password': password}
gost_path.write_text(json.dumps(gost, indent=2) + '\n')
(directory / 'relay.env').write_text(
    f'RELAY_GOST_USERNAME={username}\nRELAY_GOST_PASSWORD={password}\n'
)
PY
```

把两个服务设为开机启动。Goward 首次启动时会创建管理员 `admin` 并生成该安装专用的初始密码。

```sh
sudo install -m 0644 relay.service gost-relay.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now gost-relay.service
sudo systemctl enable --now relay.service
```

## 4. 开启 HTTPS

在同一个 SSH 会话下继续执行。Nginx 先提供 HTTP 验证目录，拿到证书后再加载管理页反代。保留 `80/tcp` 和验证目录以便续期。 [Certbot webroot 文档](https://eff-certbot.readthedocs.io/en/stable/using.html#webroot) [Let's Encrypt HTTP-01 验证](https://letsencrypt.org/docs/challenge-types/#http-01-challenge)

```sh
sudo install -d -m 0755 /var/www/goward-acme
sudo tee /etc/nginx/sites-available/goward-http >/dev/null <<EOF
server {
    listen 80;
    listen [::]:80;
    server_name $relay_domain;

    location ^~ /.well-known/acme-challenge/ {
        root /var/www/goward-acme;
    }
    location / {
        return 301 https://\$host\$request_uri;
    }
}
EOF
sudo ln -s /etc/nginx/sites-available/goward-http /etc/nginx/sites-enabled/goward-http
sudo nginx -t && sudo systemctl reload nginx
sudo certbot certonly --webroot --webroot-path /var/www/goward-acme \
  --cert-name "$relay_domain" -d "$relay_domain"

sed "s/relay\.example\.com/$relay_domain/g" openresty-forward.conf |
  sudo tee /etc/nginx/sites-available/goward-https >/dev/null
sudo ln -s /etc/nginx/sites-available/goward-https /etc/nginx/sites-enabled/goward-https
sudo nginx -t && sudo systemctl reload nginx

sudo mkdir -p /etc/letsencrypt/renewal-hooks/deploy
printf '#!/bin/sh\nsystemctl reload nginx\n' |
  sudo tee /etc/letsencrypt/renewal-hooks/deploy/goward-nginx >/dev/null
sudo chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/goward-nginx
sudo systemctl enable --now certbot.timer
sudo certbot renew --dry-run
```

## 5. 验证和升级

- 首次访问 `https://relay.example.com`，用 `admin` 和 `sudo cat /var/lib/relay/relay.db.initial-admin-password` 读到的密码登录。按页面提示更换用户名和密码，再用新账号重新登录。保存成功后服务会删除初始密码文件。
- 在「账号管理」创建用户并设置通道总数、同时启用数和带宽。创建一条指向可用公网目标的通道，等页面显示「已监听」，再用对应协议从 VPS 外连接分配的入口端口。
- 用 `sudo ss -lntup` 确认 `8080` 和 `18080` 只监听 `127.0.0.1`。排查服务启动失败可用 `sudo journalctl -u relay -u gost-relay -n 100 --no-pager`。
- 更新网页和业务代码时，重新编译并上传 `relay-linux`，备份 `/etc/relay/` 和 `/var/lib/relay/relay.db`。在线备份 SQLite 用 `.backup`。离线复制前先停止 `relay.service`。安装新二进制后执行 `sudo systemctl restart relay`，配置和数据库继续使用原来的文件。
