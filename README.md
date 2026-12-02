# CDT-Monitor Worker ☁️

> [wang4386/CDT-Monitor](https://github.com/wang4386/CDT-Monitor) 的 **Cloudflare Workers 移植版**
> 阿里云 CDT 流量监控与自动化熔断工具，使用 Cloudflare D1 和每分钟 Cron，零服务器成本部署。

## 功能

- ✅ **多账号聚合监控** — 统一面板管理多个阿里云账号 CDT 流量与 ECS 实例状态
- ✅ **流量熔断** — 阈值自定义（默认 95%），超限自动停机（普通/节省停机）或仅告警
- ✅ **实例保活** — 抢占式实例在工作时段意外关机自动拉起
- ✅ **定时任务** — 每日定时开关机计划（Asia/Shanghai 时区）
- ✅ **通知推送** — SMTP 邮件 / Telegram / Webhook，支持测试发送
- ✅ **费用分析** — 余额 + 实例当月账单（BSS API，带 6 小时缓存）
- ✅ **历史图表** — 近 24 小时曲线 + 近 30 天柱状图（ECharts）
- ✅ **系统日志** — 动作日志 / 心跳日志双 Tab，自动清理
- ✅ **登录保护** — D1 服务端会话、PBKDF2 密码哈希、通行密钥 + IP 失败锁定（15 分钟 5 次）
- ✅ **前端面板** — Workers 版 Vue + Tailwind 管理界面

### 上游适配

本版对照 [CDT-Monitor 的 7237a9d](https://github.com/wang4386/CDT-Monitor/tree/7237a9d512d2bba4b73686316ce3e45d1b96b19b) 移植。状态页面只读取 D1，定时任务和手动刷新负责更新阿里云数据。管理员可查看公网 IPv4/IPv6，IPv6 网卡回退查询需要 RAM 权限 `ecs:DescribeNetworkInterfaces`。全局及单实例支持日报，定时开关机支持北京时间的五字段 Cron 和 10 分钟补偿。

**Android 小组件**　在系统配置创建 API Key，复制到[上游客户端](https://github.com/wang4386/CDT-Monitor/releases)。站点地址填写 Worker 的 HTTPS 地址。新密钥默认为只读，勾选实例控制可开启刷新和开关机权限。密钥可以逐个撤销。

**升级**　首次请求自动扩展已有 D1 表结构。升级后请使用原密码重新登录，首次成功登录会迁移旧密码。已保存的密钥在配置表单留空即可沿用。通行密钥需在同一个 HTTPS 域名上登记和使用。

**D1 凭据加密**　可为 Worker 配置 Secret `CDT_ENCRYPTION_KEY`（使用 `openssl rand -base64 32` 生成）。设置后保存一次面板配置，现有阿里云和通知密钥会用 AES-256-GCM 写入 D1。请妥善保存该密钥，已加密的数据依赖同一密钥读取。

## 架构对比

| | 早期原版 (PHP) | 本版 (Workers) |
|---|---|---|
| 运行环境 | PHP 8 + Nginx + Composer | **Cloudflare Workers（免费额度）** |
| 存储 | SQLite 文件 | **D1 数据库** |
| 定时任务 | Crontab 每分钟 | **Workers Cron Triggers 每分钟** |
| 阿里云 API | alibabacloud SDK | 原生 fetch + HMAC-SHA1 签名（WebCrypto） |
| SMTP | PHPMailer | Workers Socket API 实现（SSL/STARTTLS） |
| 费用 | VPS 月租 | **免费**（10 万请求/天） |

## 部署

### 🚀 方式一：Workers Builds（Git 集成，push 即自动部署，全自动）

连接你**已有的** GitHub 仓库，代码 push 后 Cloudflare 自动重新部署，**无需手动创建/绑定任何资源**（D1 数据库由 wrangler auto-provision 自动创建并绑定）。

1. **连接仓库**
   - Dashboard → Workers & Pages → **Create** → **Workers** → **Deploy with Git**
   - 授权 GitHub → 选择 `saving0/cdt-monitor-worker` → 分支 `main`
   - 构建/部署命令保持默认（`npm run deploy`）
2. **添加 Cron 触发器**（监控需要，可选但建议）
   - **Settings** → **Triggers** → **Cron Triggers** → `* * * * *`
3. **初始化表结构**（首次部署后执行一次）
   - 项目 → **Console** 运行（或本地执行）：
   ```bash
   npx wrangler d1 execute cdt_monitor --remote --file=./schema.sql
   ```
4. **完成** — 以后每次 `git push` 到 main 自动重新部署

> 💡 `wrangler.toml` 中 D1 绑定只声明 `database_name` 不写 `database_id`，wrangler 部署时会自动创建同名数据库（若不存在）或复用（若已存在），无需手动绑定。

### 🚀 方式二：一键脚本（全自动）

只需 Node.js 22+，一条命令：

```bash
git clone git@github.com:saving0/cdt-monitor-worker.git
cd cdt-monitor-worker
./deploy.sh
```

脚本自动完成：登录检查（首次打开浏览器授权）→ 部署（D1 自动创建/复用）→ 初始化表结构。**重复运行安全**。

### 方式三：Deploy Button（一次性部署，仅适合尝鲜）

[![Deploy to Cloudflare Workers](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/saving0/cdt-monitor-worker)

点击按钮 → 授权 → 按引导创建资源并部署。⚠️ 每次部署独立，**代码更新不会自动重新部署**，且需要手动处理 D1 绑定，长期使用请用方式一或方式二。

```bash
git clone git@github.com:saving0/cdt-monitor-worker.git
cd cdt-monitor-worker
npm install
npx wrangler d1 create cdt_monitor        # 把输出的 database_id 填入 wrangler.toml
npx wrangler d1 execute cdt_monitor --remote --file=./schema.sql
npx wrangler deploy
```

部署成功后你会看到 `https://cdt-monitor.你的子域.workers.dev`。

### 初始化系统

浏览器打开上面的 URL → 首次访问进入初始化向导 → 设置管理员密码 → 添加阿里云账号（AccessKey/Secret、区域、实例 ID、流量上限、定时计划）→ 保存。

## 本地开发

```bash
npx wrangler d1 execute cdt_monitor --local --file=./schema.sql   # 初始化本地 D1
npx wrangler dev --local                                          # 本地启动 :8787
curl "http://localhost:8787/cdn-cgi/local/scheduled" -X POST      # 手动触发定时任务
```

## 阿里云权限要求

监控账号的 AccessKey 需要以下权限：

- `AliyunCDTReadOnlyAccess` — CDT 流量查询
- `AliyunECSReadOnlyAccess` — 实例状态查询
- `AliyunECSFullAccess`（自动停机/开机需要）— 实例控制
- BSS 只读权限（费用分析需要，可选）— 余额/账单查询

> ⚠️ 安全建议：使用 RAM 子账号并授予最小权限，不要把主账号 AccessKey 填入。

## 注意事项

- 定时任务按 **Asia/Shanghai** 时区执行（与原版 Docker 一致）
- 通知渠道 SMTP 依赖 Workers 的 Socket API，免费计划可用
- Telegram 支持自定义 API 代理地址（`proxy_type=custom`）
- 数据存在 Cloudflare D1（免费 5GB），账号密钥以明文存储于 D1（与原版 SQLite 一致），请勿公开面板地址

## License

MIT
