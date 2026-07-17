# zen —— 加密 .env 管理器

[English](README.md) | [中文](README.zh.md)

本地优先、单二进制、零依赖、跨平台的 `.env` 加密管理 CLI。

用主密码加密 `.env` 文件，加密产物可安全提交 git；运行时通过 `zen run` 解密并注入到子进程环境变量。

## 特性

- **加密存储**：ChaCha20-Poly1305 AEAD + PBKDF2-SHA256（200k 迭代）
- **多环境**：dev / staging / production 一键切换
- **零依赖**：仅依赖 Zig 标准库
- **单二进制**：ReleaseSmall 约 200KB
- **跨平台**：macOS + Linux
- **无 SaaS**：完全本地，密钥从不离开主机

## 安装

### 从源码构建

需要 [Zig 0.16.0](https://ziglang.org/) 或更高版本。

```bash
git clone <repo-url> zen
cd zen
zig build -Doptimize=ReleaseSmall
install zig-out/bin/zen /usr/local/bin/  # 或放到 PATH 任意位置
```

### 验证

```bash
zen --help  # 看到用法说明即安装成功
```

## 快速开始

```bash
# 1. 初始化项目配置
zen init

# 2. 创建明文 .env（不提交 git）
cat > .env << 'EOF'
DATABASE_URL=postgres://localhost/dev
API_KEY=secret123
EOF

# 3. 加密（提示输入主密码，需确认）
zen encrypt .env
# → 生成 .env.dev.enc（可提交 git）

# 4. 切换环境（多环境场景）
zen use dev

# 5. 注入环境变量运行命令
zen run -- ./server
zen run -- env | grep API_KEY
```

## 命令参考

### `zen init`

在当前目录创建 `.zen/config.toml`。已初始化会报错退出。

```bash
zen init
```

### `zen encrypt <file>`

加密明文 `.env` 为 `.env.<env>.enc`。

- 环境名从文件名推断：`.env` → `dev`，`.env.staging` → `staging`
- 提示输入主密码并要求确认
- 默认覆盖同名 `.enc` 文件

```bash
zen encrypt .env              # → .env.dev.enc
zen encrypt .env.staging      # → .env.staging.enc
```

### `zen decrypt <file>`

解密 `.env.<env>.enc` 到 stdout。

```bash
zen decrypt .env.dev.enc
zen decrypt .env.dev.enc > .env.restored
```

错误密码会干净失败（`wrong password or corrupted file`），不崩溃。

### `zen use <env>`

切换 `config.toml` 中的 `current` 环境。环境必须已在配置中声明。

```bash
zen use staging
zen use production
```

### `zen run -- <cmd...>`

解密当前环境的 `.env.<current>.enc`，注入到子进程环境变量后执行命令。

- `--` 之后全部作为子进程 argv
- 子进程继承父进程环境变量，解密变量会覆盖同名项
- 透传子进程退出码

```bash
zen run -- ./bin/server --port 8080
zen run -- python manage.py migrate
zen run -- env                    # 验证注入结果
```

## 配置

配置文件位于 `.zen/config.toml`，由 `zen init` 创建：

```toml
environments = ["dev", "staging", "production"]
current = "dev"
cipher = "chacha20-poly1305"
kdf = "pbkdf2-sha256"

[kdf_params]
iterations = 200000
```

| 字段 | 说明 |
|---|---|
| `environments` | 声明的环境列表，`zen use` 只能切换到此列表中的项 |
| `current` | 当前环境，由 `zen use` 修改，决定 `zen run` 读取哪个 `.enc` |
| `cipher` | 加密算法（目前仅支持 `chacha20-poly1305`） |
| `kdf` | 密钥派生函数（目前仅支持 `pbkdf2-sha256`） |
| `kdf_params.iterations` | PBKDF2 迭代次数，默认 200000（OWASP 2026 建议） |

## 文件结构

```
项目/
├── .env                    # 明文（gitignore）
├── .env.staging            # 明文（gitignore）
├── .env.dev.enc            # 加密的 dev 环境（提交 git）
├── .env.staging.enc        # 加密的 staging 环境（提交 git）
└── .zen/
    └── config.toml         # zen 配置（提交 git）
```

建议的 `.gitignore`：

```
.env
.env.*
!.env.*.enc
```

## 加密方案

**算法**：ChaCha20-Poly1305 AEAD（标准库 `std.crypto.aead`）

**密钥派生**：PBKDF2-SHA256，迭代次数由 `config.toml` 控制，默认 200000

**密文格式**：

```
+--------+-------+----------+-----------+------------------+
| magic  | ver   | salt(16) | nonce(12) | ciphertext + tag |
| "ZEN1" | 0x01  |          |           | (16 字节 tag)    |
+--------+-------+----------+-----------+------------------+
  4 字节  1 字节   16 字节    12 字节     变长
```

- `magic` + `version` 作为 AEAD associated data，防止头部被替换
- 每次 `encrypt` 生成新的随机 `salt` 和 `nonce`，相同明文加密后密文不同
- `tag` 验证失败即返回 `AuthenticationFailed`，密码错误时干净退出

## 开发

### 构建

```bash
zig build                          # Debug 构建
zig build -Doptimize=ReleaseSmall  # 最小体积发布
```

### 测试

```bash
zig build test --summary all
```

当前 63 个单元测试全过，覆盖加密往返、密码派生、.env 解析、TOML 配置解析、路径推断等。

### 模块结构

```
src/
├── main.zig        # CLI 入口，调用 cli.run
├── cli.zig         # 参数解析 + 5 个命令实现
├── crypto.zig      # ChaCha20-Poly1305 加密/解密
├── kdf.zig         # PBKDF2-SHA256 密钥派生
├── env.zig         # .env 文件解析/序列化
├── config.zig      # TOML 配置读写
├── password.zig    # TTY 无回显密码输入
└── root.zig        # 模块导出
```

### 端到端测试

```bash
cd /tmp/zen-e2e
zen init
cat > .env << 'EOF'
API_KEY=secret123
DATABASE_URL=postgres://localhost/dev
EOF
zen encrypt .env            # 输入主密码
zen decrypt .env.dev.enc    # 输入相同密码，应看到明文
zen use dev
zen run -- env | grep API_KEY
```

## 安全说明

- **主密码不存储**：每次 `encrypt` / `decrypt` / `run` 都需要输入
- **内存清零**：派生密钥和密码缓冲用 `std.crypto.secureZero` 清零
- **无网络**：zen 不发起任何网络请求
- **加密产物可提交 git**：`.env.*.enc` 设计为可共享
- **密钥不在日志**：错误信息不泄露密钥或明文

## 限制

- 暂不支持 Windows（计划后续支持）
- 不做密码缓存（每次提示，后续可加系统钥匙串集成）
- `.env` 解析不支持变量插值（`$VAR` 按字面字符）
- 不支持 shell 补全（计划后续支持）

## License

MIT
