# SINOSHOP 善樂生健康系統（sinoshop-health）

个人健康动态数据库的 Web 实现：**Hono + Cloudflare Workers + D1 + R2**，前端为原生 PWA（无构建步骤）。

> 设计取向：健康数据优先留存在用户可管辖的边界内；服务端不持有明文口令；所有口令使用 PBKDF2-HMAC-SHA256（100000 次 / 16 字节盐 / `base64url(salt)$base64url(hash)`）。

---

## 1. 目录结构

```
src/
  index.ts        主应用：认证、饮食/健康记录、食物库、订阅门禁、公开接口
  admin.ts        管理端路由与审计（/api/admin/*）
  balance.ts      营养均衡累计分析（DRIs）
  recommend.ts    推荐引擎
public/           PWA 静态资源（index.html / admin.js / sw.js / 图标）
schema.sql        主库结构（58 张表）
schema_admin.sql  管理端扩展表（审计、TOTP 等）
verify/           公开内容门禁（CI 卡点）
scripts/          运维脚本（管理员引导等）
```

## 2. 本地开发

```bash
npm install
npx wrangler dev            # 本地 Worker + 本地 D1
npm run check                # tsc 类型门禁
npm run gates                # 公开内容三道门禁
```

本地首次需要建库：

```bash
npx wrangler d1 execute health-prod --local --file=./schema.sql
npx wrangler d1 execute health-prod --local --file=./schema_admin.sql
```

本地密钥写入 `.dev.vars`（已被 `.gitignore` 排除，切勿提交）：

```
JWT_SECRET=<至少 32 字节随机串>
```

## 3. 部署（GitHub → Cloudflare）

仓库是**源码唯一真相源**，Cloudflare Workers 是运行时。推送到 `main` 即触发部署：

| 位置 | 名称 | 用途 |
|---|---|---|
| GitHub Secret | `CLOUDFLARE_API_TOKEN` | Workers 部署令牌 |
| GitHub Secret | `CLOUDFLARE_ACCOUNT_ID` | Cloudflare 账户 ID |
| Worker | `sinoshop-health` | 运行时 |
| D1 | `health-prod` | 主数据库 |
| R2 | `nutrition-images` | 食品图像等静态资源 |

首次配置：

```bash
wrangler secret put JWT_SECRET          # 会话签名密钥
wrangler secret put RESEND_API_KEY       # 邮件通道（可选）
wrangler secret put RESEND_FROM
```

路由与自定义域在 `wrangler.toml` 的 `routes` 段配置，切换窗口启用。

## 4. 管理员引导

管理员账号不随代码分发。请在本地生成口令哈希，再执行到目标 D1：

```bash
python scripts/seed_admin.py '你的口令' --email you@example.com --name admin
```

脚本会打印可直接执行的 `INSERT` / `UPDATE` 语句。变更口令后请同步 `token_version = token_version + 1`，以使既有会话立即失效。

## 5. 公开内容门禁

`.github/workflows/deploy.yml` 在部署前执行 `verify/run_gates.py`，任一门禁失败即中止部署：

| 门禁 | 作用 |
|---|---|
| `check_public_workflow_leak.py` | 内部指令链与状态流转类表述不得进入公开材料 |
| `check_forbidden_char.py` | 全局禁字与代号词零命中 |
| `check_secrets.py` | 凭据、密钥、退役主机指纹零命中 |

## 6. 会话与失效机制

- 会话令牌为自定义两段式格式（`body.signature`，HMAC-SHA256），不含 `alg` 字段，因此不存在算法混淆攻击面。
- 载荷为 `{ sub, role, nickname?, ver, exp }`，有效期 7 天。
- 登出、修改口令、邮件重置、管理端停用或降权，均以 `token_version + 1` 使既有会话**下一请求即失效**。

## 7. 健康数据合规字段

健康类表统一携带 `region`（数据驻留分区）、`consent_id`（同意书凭据）、`source`（来源标记），便于分库迁移与合规举证。

## 8. 许可

代码授权待项目方裁定；在此之前按保留所有权利处理。
