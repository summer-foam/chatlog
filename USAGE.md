# Chatlog 使用说明（简版）

本目录包含两部分：

| 组件 | 位置 | 说明 |
| --- | --- | --- |
| chatlog 后端 | `bin/chatlog.exe` | 读取微信数据、解密、提供 HTTP API |
| Chatlog Web | `chatlog-web-main/` | 浏览器界面，连接后端或导入本地明文库 |

> `bin/chatlog.exe.prev` 是旧版本备份，可随时改回。

---

## 1. 启动后端

### 方式 A：TUI（推荐）

先登录微信，然后运行：

```powershell
.\bin\chatlog.exe
```

按菜单依次操作：

1. 选择账号
2. **获取密钥**
3. **解密数据**
4. **开启 HTTP 服务**

TUI 默认服务地址是 `127.0.0.1:5030`。

### 方式 B：命令行

```powershell
# 1. 获取密钥（微信需保持登录）
.\bin\chatlog.exe key

# 2. 解密数据
.\bin\chatlog.exe decrypt -p windows -v 4 `
  -d "C:\Users\<用户>\Documents\xwechat_files\<wxid_xxx>" `
  -w "D:\chatlog-data" `
  -k "<数据密钥>"

# 3. 启动 HTTP 服务（注意显式绑定 127.0.0.1）
.\bin\chatlog.exe server -p windows -v 4 `
  -d "C:\Users\<用户>\Documents\xwechat_files\<wxid_xxx>" `
  -w "D:\chatlog-data" `
  -k "<数据密钥>" `
  -a 127.0.0.1:5030
```

> `server` 子命令默认监听 `0.0.0.0:5030`，会把聊天 API 暴露到局域网。务必加 `-a 127.0.0.1:5030`。

### 手动填写密钥

自动获取失败时（微信 4.0.3.39+ 常见），用 `wx_key`、`wcdb-key-tool` 等工具取出密钥，然后：

- TUI：**设置 → 设置数据密钥**
- 或命令行加 `-k`
- 或配置文件 `data_key`

微信 4.1+ 可能每个库一把密钥，用逗号/分号/换行分隔多把即可：

```powershell
-k "key1,key2,key3"
```

也兼容 `x'<64位key><32位salt>'` 格式；passphrase 与原始密钥会自动识别。

---

## 2. 启动 Web 界面

```powershell
cd chatlog-web-main
npm ci
npm run serve -- --host 127.0.0.1
```

打开：

- 主界面：<http://127.0.0.1:8080/>
- 演示模式（无需后端）：<http://127.0.0.1:8080/dashboard?demo=1>

开发服务器默认把 `/api`、`/image` 等请求代理到 `http://127.0.0.1:5030`。如果后端换了端口：

```powershell
$env:CHATLOG_PROXY_TARGET="http://127.0.0.1:5031"
npm run serve -- --host 127.0.0.1
```

### Web 端接入数据

打开 **数据来源 / 连接设置**：

- **连接 chatlog 服务**：地址留空使用同源代理；也可以直接填 `http://127.0.0.1:5030`。
- **本地导入**：选择已解密、已合并 WAL 的微信 4.x SQLite 数据库（目录或多个 `.db`）。
- 只想看界面：使用上面的 `?demo=1`。

### 生产构建

```powershell
cd chatlog-web-main
npm run build
```

把 `dist/` 部署到静态服务器，并将前端路由回退到 `index.html`。

---

## 3. 常见问题

| 现象 | 处理 |
| --- | --- |
| `no valid key found` | 微信版本过高，自动取密钥失效；按上面方法手动填密钥，或临时降级到 4.0.3.36 取一次 |
| `wechat process not found` | 微信主进程未启动/未登录；只开小程序窗口不算 |
| Web 页面能开但没数据 | 确认 5030 可访问：`Invoke-WebRequest http://127.0.0.1:5030/api/v1/session`；检查 Web 的「连接设置」 |
| 5030 / 8080 被占用 | 后端换 `-a 127.0.0.1:5031`，Web 用 `--port 8081`，并同步 `CHATLOG_PROXY_TARGET` |
| `npm ci` 报 `yorkie` / spawn EPERM | 用 `npm ci --ignore-scripts`（只跳过 Git hooks） |
| TUI 花屏/乱码 | 使用 Windows Terminal 运行 |
| 图片打不开 | 需要单独设置**图片密钥**（4.0.3+ 图片使用 AES 加密） |

---

## 4. 安全提醒

- 后端和 Web 都只绑定 `127.0.0.1`，不要直接暴露到公网或局域网。
- 浏览器本地档案没有额外加密，请勿在公共电脑导入聊天数据。
- 导出的 CSV / JSON / 文本包含聊天正文，请妥善保管。

---

## 5. 重新编译（可选）

仓库不包含 C 编译器。完整构建需要 cgo 工具链（`go-sqlite3`、`go-lame`、`go-silk`），可使用 MinGW-w64、clang 或便携版 Zig。

如果使用便携版 Zig（把路径换成自己的 `zig.exe`；类似 `.tools/` 的本地工具目录已被 `.gitignore` 忽略）：

```powershell
$zig = "<你的路径>\zig.exe"
$env:CC = "$zig cc"
$env:CGO_ENABLED = "1"
$env:GOOS = "windows"
$env:GOARCH = "amd64"
$env:ZIG_GLOBAL_CACHE_DIR = "$PWD\.tools\zig-global-cache"
$env:ZIG_LOCAL_CACHE_DIR  = "$PWD\.tools\zig-local-cache"
go build -trimpath -ldflags "-s -w" -o bin/chatlog.exe .
```

Web 端重新安装/构建：

```powershell
cd chatlog-web-main
npm ci --ignore-scripts
npm run build
```
