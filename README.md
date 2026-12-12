# goward

自托管的 TCP/UDP 端口转发控制面板。管理员批准可转发的目标，用户在授权范围内自助建立、暂停和恢复转发规则；真实转发由一个专用 GOST v3 实例完成。

- 管理服务：Go + SQLite，负责账号、会话、授权、配额、规则与审计
- 转发进程：GOST v3，由本服务通过其管理 API 驱动
- 管理页只做登录、配置和状态展示，不承载被转发的流量

## 架构

```text
浏览器 → OpenResty :443 → relay（仅回环）
                             ├─ SQLite：账号、授权、规则、审计
                             └─ GOST 管理 API（仅回环 + Basic Auth）

客户端 → 公网端口（TCP 或 UDP）→ GOST → 目标服务
```

- **SQLite 是唯一持久规则来源。** GOST 的启动配置只包含管理 API；通过 API 创建的转发服务不会写回配置文件，重启后全部消失，由收敛器按 SQLite 重建。
- 管理服务不转发数据、不执行用户输入的命令，也不修改反向代理的配置。

## 目录

| 路径 | 作用 |
| --- | --- |
| `cmd/relay` | 命令入口：`serve` 与 `admin-init` |
| `internal/store` | SQLite 数据模型、事务、配额、审计、版本条件回写 |
| `internal/gost` | GOST 管理 API 的窄接口客户端，以及测试用的 `Fake` |
| `internal/reconciler` | 把记录的意图应用到 GOST，并回写实际状态 |
| `internal/web` | 登录、CSRF、规则页面与管理员页面 |
| `internal/config` | 配置加载与校验（含生产安全约束） |
| `internal/testfixture` | 本地 TCP/UDP echo 与真实 GOST 进程夹具 |
| `internal/integration` | 针对真实 GOST 的验收测试 |
| `deploy/` | GOST 启动配置、OpenResty 站点片段、systemd 单元 |

## 本地运行

需要 Go 1.27 和 GOST v3.3.3。

```sh
# 1. 准备一个专用于本项目的 GOST（版本固定，换版本要重跑同一套验收）
#    下面是 macOS arm64 的例子，其他平台换成对应的发布包
mkdir -p .tools/gost && cd .tools/gost
curl -sL -o gost.tar.gz https://github.com/go-gost/gost/releases/download/v3.3.3/gost_3.3.3_darwin_arm64.tar.gz
tar xzf gost.tar.gz && rm gost.tar.gz && cd ../..

# 2. 配置
cp config.example.json config.json     # 按需修改；GOST 凭据可用环境变量覆盖

# 3. 启动专用 GOST（只开管理 API）。凭据必须和 config.json 里的一致；
#    deploy/gost.json 是给服务器用的模板，这里直接生成一份本地用的
cat > .tools/gost.json <<'EOF'
{"api":{"addr":"127.0.0.1:18080","auth":{"username":"relay","password":"change-me"}},"log":{"level":"info"}}
EOF
.tools/gost/gost -C .tools/gost.json

# 4. 建库、建首位管理员、启动
go build -o relay ./cmd/relay
RELAY_ADMIN_PASSWORD='换成你自己的密码' ./relay admin-init -config config.json
./relay serve -config config.json
```

本地默认 `cookie_secure: false` 且允许回环目标，这两项只用于没有 HTTPS 的本地测试；生产配置会拒绝它们。

## 配置

| 字段 | 含义 |
| --- | --- |
| `production` | 置 true 后启用生产约束（见下） |
| `http_addr` | 管理服务监听地址；生产必须是回环，由反向代理对外 |
| `public_host` | 展示给客户端的入口地址，拼在端口前 |
| `cookie_secure` | 会话 Cookie 的 Secure 属性；生产必须为 true |
| `trusted_proxies` | 允许设置 `X-Forwarded-For` 的代理；不在列表内一律忽略 |
| `db_path` / `port_min` / `port_max` | SQLite 路径与公网端口池 |
| `allow_private_targets` | 是否允许回环/私网/链路本地目标；生产必须为 false |
| `self_ips` | 本机地址，永远不能作为转发目标 |
| `gost_base_url` / `gost_username` / `gost_password` | GOST 管理 API；必须是回环地址 |
| `listen_host` | GOST 绑定公网端口的地址，留空表示所有网卡 |
| `udp_keepalive` / `udp_idle_ttl` | UDP 监听器的 keepalive 与空闲 TTL |
| `reconcile_interval` | 全量对齐间隔，默认 15 秒（这是检查间隔，不是恢复 SLA） |

`RELAY_GOST_USERNAME` / `RELAY_GOST_PASSWORD` 会覆盖文件里的凭据，建议在服务器上用环境变量。

生产配置（`production: true`）会拒绝启动，如果：缺少 GOST 凭据、`cookie_secure` 为 false、允许私网目标、监听地址不是回环，或者 GOST 管理 API 不在回环上。

## 测试

```sh
go test ./...
go test -race ./...
```

用到真实 GOST 的集成测试通过 `GOST_BIN` 或 `.tools/gost/gost` 找二进制，找不到会 `t.Skip` 并说明原因。测试只用回环地址和测试专用端口，不会碰 30000–30019 这个生产端口池。

## 已实测的 GOST v3.3.3 行为

以下都是对 `gost 3.3.3 (darwin/arm64)` 实测得到的，换版本必须重测：

| 场景 | 实际行为 |
| --- | --- |
| 路由前缀 | `/config/services`、`/config/services/{name}`；**没有 `/api` 前缀**（`/api/config/services` 返回 404） |
| 鉴权 | Basic Auth；缺失或错误凭据返回 401 |
| 创建成功 | 200 `{"msg":"OK"}` |
| 重名 | 400 `{"code":40002}` |
| 端口绑不上 | **HTTP 500** `{"code":40003}`，且服务不会被创建 |
| 删除不存在的服务 | 400 `{"code":40004}`，**不是 404** |
| 查询不存在的服务 | **200 + `{"data":null}`**，必须用 `data == null` 判断存在性 |
| 未知路由 | 404 纯文本 |
| 重启后 | 通过 API 创建的服务全部消失，配置文件不被写回 |
| 目标写域名 | GOST 会接受，所以固定 IP 由本项目自己强制 |
| 不给 `addr` | GOST 会随机监听一个端口，所以监听地址由本项目自己强制 |

因为「查询缺失返回 200」和「删除缺失返回 400」，客户端只有把**确认来自 GOST 的 40004** 才当作服务已不存在；普通 400、路由 404、超时、鉴权失败都不会用来释放端口。

## 规则状态

- 期望状态：`enabled` / `paused` / `deleting`
- 实际状态：`unknown` / `listening` / `stopped` / `failed`
- 页面显示：已暂停、启用中、已监听、停用中、删除中、失败／状态未知
- 「已监听」只在 GOST 确认监听之后才显示；创建返回 200 不算确认
- 目标可达性单独一列，第一版固定显示「未验证」

暂停保留端口、不占启用配额；删除要先记为 `deleting`，直到 GOST 确认服务已移除才硬删并释放端口，审计记录保留。

## 安全边界

- 登录只保护管理页，**不能认证被转发的流量**。不限制来源时入口就是公开的，依赖目标服务自己的认证或白名单。
- 会话 Cookie：host-only、HttpOnly、SameSite=Lax，生产强制 Secure。
- 所有变更都在后端重新做授权与 CSRF 校验；隐藏按钮不是权限控制。
- 目标只保存管理员核准的固定公网 IP，默认拒绝私网、回环、链路本地、元数据地址和本机地址；运行和对账都不解析域名。
- 秘密不写进代码，也不写进日志。

## 部署

交付物在 `deploy/`：

- `deploy/gost.json`：GOST 启动配置（只含管理 API）
- `deploy/openresty-forward.conf`：管理页站点片段，登录端点按真实对端 IP 限速
- `deploy/relay.service`、`deploy/gost-relay.service`：systemd 单元

上线前请逐条确认：域名的 A/AAAA 记录与解析方式、现有的 443 站点、上游网络与主机防火墙规则、目标服务管理者的同意，以及服务商的端口政策。首批只放行实际需要的协议与端口，不要直接放开整个端口池。

## 第一版没有做的

- 每条规则的并发与流量上限：已验证 GOST v3.3.3 支持命名 `climiter` / `quotas` 并可被服务引用，但没有接入。
- 目标可达性的协议级验证（所以显示「未验证」）。
- 通过 Unix socket 暴露 GOST 管理 API（首版走回环 + 鉴权）。
- 自助注册、多节点、高可用、通知与完整工单。
