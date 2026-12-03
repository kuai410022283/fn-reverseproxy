# IKWBPY 诊断报告：系统证书无法读取

- 对应 Issue：https://gitee.com/laoknas/fn_fpk_packages/issues/IKWBPY
- 涉及代码：`serverSourceCode/proxy/proxy.go`、`config/privilege`、`app/ui/config`
- 上游基线：GitHub `Brian099/fn_fpk_packages@1c6a306`（2026-09-22，manifest 版本 1.0.11）
- 验证设备：本机 fnOS `1.2.1202`，x86_64
- 撰写时间：2026-12-03

---

## 1. 结论

**根因是 Linux 文件权限（DAC），不是证书格式或路径规则变化。**

- 应用按 `config/privilege` 以专用包用户 `fn-reverseproxy` 运行；
- 飞牛把证书链与私钥存放在 `/usr/trim/var/trim_connect/ssls/<domain>/<ts>/`，文件权限为 `-rw-rw---- root:www-data`；
- 包用户 `fn-reverseproxy` 不在 `www-data` 组，`tls.LoadX509KeyPair` 读私钥时被拒 → 证书缓存为 0 → 所有 HTTPS 规则 TLS 握手失败。

同时纠正 Issue 标题的描述：**应用进程是正常启动的**（`Process started successfully`），失败点是 TLS 证书加载与握手，不是"装完起不来"。HTTP/管理页面本身不受影响。

用户提交的补丁方向正确（`join-groups: ["www-data"]`，符合官方文档），但需要补充两点才能算完整解决：

1. `privilege` 只在安装/升级时生效，改运行中的目录无效，必须重新打包（建议 1.0.12）后安装/升级；
2. 组归属属于"当前版本实现细节"，未来若飞牛把证书收成 `0600 root:root`，组方案会再次失效 —— 代码侧需要有可读性自检、可配置证书源与热加载作为兜底。

---

## 2. 证据链

### 2.1 用户日志（Issue 正文）

```
WARNING: Failed to load cert for domain 'me.example.top':
  open /usr/trim/var/trim_connect/ssls/me.example.top/1790602207/fullchain.crt: permission denied
[CERT-LOOKUP] FAIL: no certificate for domain='me.example.top'
http: TLS handshake error ...: no certificate for me.example.top
```

`permission denied` 说明文件存在且路径解析成功，失败在**读权限**，与 JSON 结构无关。

### 2.2 本机复现（同一缺陷）

`/vol1/@appdata/fn-reverseproxy/info.log`（2026-11-20 / 11-28 两次启动）：

```
WARNING: Failed to load cert for domain 'kami.laokhome.cn':
  open /usr/trim/var/trim_connect/ssls/kami.laokhome.cn/1783261535/fullchain.crt: permission denied
```

进程身份：

```
$ ps -o pid,user,group,cmd -p $(cat /vol1/@appdata/fn-reverseproxy/app.pid)
3927  fn-reve+  fn-reve+  .../reverseproxy_x86_64 -cd /vol1/@appdata/fn-reverseproxy ...
```

### 2.3 权限事实

```
$ namei -l /usr/trim/var/trim_connect/ssls/kami.laokhome.cn/1783261535/fullchain.crt
drwxr-xr-x root root  ... ssls
drwxr-xr-x root root  ... 1783261535
-rw-rw---- root www-data  fullchain.crt     ← 组可读，其他用户不可读

$ getent group fn-reverseproxy
fn-reverseproxy:x:974:fn-reverseproxy       ← 无 www-data 附加组
```

实测对照：

```
$ su -s /bin/sh www-data       -c "head -c 30 .../fullchain.crt"  → 可读（BEGIN CERTIFICATE）
$ su -s /bin/sh fn-reverseproxy -c "head -c 30 .../fullchain.crt"  → Permission denied
```

### 2.4 证书配置格式没有变化

`/usr/trim/etc/network_cert_all.conf` 为 `-rw-r--r-- root root`，应用**可以**读到；字段 `domain / san / certificate / fullchain / privateKey` 与 `proxy.go:fnosCert` 结构完全一致。因此本 Issue 与"配置文件结构变更"无关，纯粹是证书文件权限收紧。

### 2.5 附带发现：UI 会误报"证书已存在"

`GetCertsList()` 用 `os.Stat` 判断可用性，而 `stat` 只需要目录穿越权限，必定成功：

```
$ curl --unix-socket .../reverseproxy.sock http://localhost/api/certs
[{"domain":"kami.laokhome.cn", ..., "exists":true}, ...]   ← 实际不可读
```

于是界面显示"证书存在"，用户却遇到握手失败，进一步掩盖了真实原因（这也是"无法启动"观感的来源之一）。

### 2.6 版本关系

- Issue 提在 Gitee 镜像（`laoknas/fn_fpk_packages`，master 停在 2026-04-07）；
- GitHub `Brian099/fn_fpk_packages` 为较新主线（`fn-reverseproxy` 最近提交 2026-08-29，整仓 2026-09-22）；
- 本次下载的 1.0.11 同样**未**修复：`config/privilege` 只有 `run-as: package` + `CAP_NET_BIND_SERVICE`。

---

## 3. 对用户补丁的评价

```json
{
  "defaults": { "run-as": "package" },
  "join-groups": ["www-data"],
  "capabilities": ["CAP_NET_BIND_SERVICE"]
}
```

| 项 | 评价 |
| --- | --- |
| 方向 | ✅ 正确。官方 `core-concepts/privilege` 明确支持 `join-groups`，用于访问"由系统用户组权限控制的资源"，与证书目录 `root:www-data 0660` 完全对应 |
| `run-as: package` | ✅ 正确，文档明确不建议 root，长期 root 的应用不能上架 |
| `CAP_NET_BIND_SERVICE` | ✅ 保留（监听 80/443 类低端口需要），无多余提权 |
| 生效方式 | ⚠️ `privilege` 在安装/升级时由系统应用，改已安装目录不生效，必须重新打包安装或升级 |
| 长效性 | ⚠️ 依赖 `www-data` 组；若后续版本改为 `0600 root:root`，需有兜底方案 |
| 观感问题 | ⚠️ 即使不修证书，也不该让用户"看不到原因"：证书失败应进 `TRIM_TEMP_LOGFILE` 与 UI 状态 |

---

## 4. 与最新开发文档（2026-12-02 版）的兼容性差距

| # | 现状 | 文档要求 / 变化 | 影响 |
| --- | --- | --- | --- |
| 1 | `app/ui/config` 使用 `/cgi/ThirdParty/fn-reverseproxy/index.cgi/` | 2026-12-02 变更记录：**移除 `index.cgi` 方案**，静态页面与系统域名访问改用**统一网关**（`gatewayPrefix` + `gatewaySocket`） | 当前系统仍可用（本机 1.2.1202 正常），但属于已下线的旧模型，新版本上架/未来系统有风险 |
| 2 | `controller` 管理 API 监听 `$TRIM_PKGVAR/reverseproxy.sock` | 网关要求 socket 位于应用 `target` 目录（`${TRIM_APPDEST}/app.sock`），只填文件名 | 迁移网关时需调整 socket 路径 |
| 3 | `config/privilege` 无 `join-groups` | 读取系统组受限资源应使用 `join-groups` | **本 Issue 根因** |
| 4 | 证书路径硬编码 `/usr/trim/etc/network_cert_all.conf`，且无证书读取公开 API | 文档未提供系统证书读取接口，属系统内部实现 | 路径/权限再变即失效，需可配置与自检 |
| 5 | 证书只在启动时加载一次（`Init → loadFnOSCerts`） | 无强制要求，但系统证书续期/重签后需重启应用 | 用户感知为"证书更新不生效" |
| 6 | `manifest` 写 `os_min_version = 0.9.0` | `join-groups`、`CAP_*` 等能力依赖较新版本 | 低版本可能忽略该字段，建议提高最低版本并在 release notes 说明 |
| 7 | 证书失败仅 `fmt.Printf` 到日志 | 生命周期脚本失败应写 `TRIM_TEMP_LOGFILE` 给出用户可见原因 | 用户不知道"哪里错了" |
| 8 | `GetCertsList` 以 `stat` 判定存在 | 无文档要求，但属可读性缺陷 | UI 误报"证书存在" |

---

## 5. 建议修复方案

### P0（必须，直接解决本 Issue）

1. `config/privilege` 增加 `"join-groups": ["www-data"]`；
2. `manifest` 版本提升到 `1.0.12`；
3. 同步 Gitee 镜像说明（Issue 在 Gitee，代码主线在 GitHub）。

### P1（健壮性与可观测性）

4. `loadFnOSCerts()`：区分 `os.IsPermission`，输出可操作提示（如"请确认应用用户已加入 www-data 组，或升级到 1.0.12+"），并把失败原因记入 `GetCertStatus()`；
5. `GetCertsList()`：改为真正"尝试打开一次"判断 `readable`，避免 UI 误报；
6. 证书热加载：监听 `network_cert_all.conf` 与证书文件 mtime，变化时重建缓存；提供 `/api/certs/reload`；
7. 证书源可配置：支持 `pkvar/certs/*` 作为覆盖目录，供系统权限再收紧时由用户/安装脚本投放证书。

### P2（中长期，跟随文档）

8. 迁移到统一网关：`app/ui/config` 增加 `gatewayPrefix: "/app/fn-reverseproxy"` 与 `gatewaySocket`，Go 服务在 `${TRIM_APPDEST}` 下监听该 socket；
9. 评估 `manifest` 的 `service_port`（1.2.1200+）用于端口声明。

不做：不改 `run-as=root`（文档不建议，且无法上架）。

---

## 6. 验证方法

| 步骤 | 命令 / 检查点 |
| --- | --- |
| 打包 | `./build_fpk_to_this_dir.sh`（或 `fnpack build`），版本 1.0.12 |
| 安装 | 覆盖安装/升级后确认 `/vol1/@appcenter/fn-reverseproxy/config/privilege` 含 `join-groups` |
| 组生效 | `ps -o user,group,cmd -p $(cat /vol1/@appdata/fn-reverseproxy/app.pid)` + `getent group fn-reverseproxy` 应含 www-data 成员 |
| 证书加载 | 日志出现 `Loaded cert for domain 'xxx'`，无 `permission denied` |
| 状态接口 | `/api/status` 的 `total_certs > 0`；`/api/certs` 的 `readable=true` |
| 端到端 | `curl -vk https://<domain>` 校验证书链与 SNI；续期证书后不重启应用也应自动生效（P1 完成后） |
| 回归 | 无证书规则、纯 HTTP 规则、TCP/UDP 转发仍正常 |

---

## 7. 待确认

1. 是否需要在 **1.0.12** 同时完成 P1（自检 + 热加载），还是一次只修权限、快速发版？
2. Gitee 镜像是否同步到 GitHub 主线（两仓已分叉约 5 个月）？
3. `os_min_version` 是否随能力提升？

---

## 8. 修复落地情况（v1.0.13）

### 已实现

| 项 | 位置 | 说明 |
| --- | --- | --- |
| 权限根因修复 | `config/privilege` | 增加 `join-groups: ["www-data"]`，保持 `run-as: package` 与 `CAP_NET_BIND_SERVICE` |
| 证书可读性自检 | `serverSourceCode/proxy/proxy.go` | 权限不足时输出可操作提示（含 join-groups 指引），并记录失败明细 |
| 状态透出 | `/api/certs/status` | 新增 `load_errors` / `permission_denied` / `hint` / `loaded_at` / `watch_interval_sec` |
| 真实可读判断 | `/api/certs` | 新增 `readable` 与 `error` 字段，修复"文件存在 = 证书可用"的误报 |
| 证书热加载 | `proxy.go` + `/api/certs/reload` | 每 30 秒检测证书文件变化自动重载；也可 POST 手动刷新 |
| 构建脚本 | `build_fpk_to_this_dir.sh` / `build_sourceCode.sh` | 修正版本号自增（原为 +0）、二进制权限统一 0755 |

### 验证记录

| 场景 | 结果 |
| --- | --- |
| 单元测试（加载 / 缺失文件 / 变更检测 / 自动热加载 / 可读判断） | `go test ./...` 全部通过 |
| 包用户未加入 www-data（旧状态） | `/api/certs/status` 报 `permission_denied: 6`，`/api/certs` 全部 `readable:false`，并提示加入 www-data 组 |
| 包用户加入 www-data 后 | 6 条证书全部加载，`total_certs: 7`（含 SAN），日志出现 `Loaded cert for domain ...` |
| 本机真实安装 v1.0.12 包并启动 | 证书加载成功，`permission_denied: 0`，进程以 `fn-reverseproxy` 用户运行 |
| HTTPS 端到端 | 未在无规则环境复测（当前无代理规则）；建议安装后在真实域名上执行 `curl -vk https://<domain>` |

### 已知限制

- `join-groups` 已写入包内 `config/privilege`，由飞牛在安装/升级时应用到包用户；CLI 无法升级同版本应用，升级验证需通过应用中心手动安装完成。
- 若后续飞牛把证书文件收紧为 `0600 root:root`，组方案将失效，需要按报告第 5 节 P1 的可配置证书源 / root 生命周期拷贝方案兜底。

### 真实安装验证（1.0.13）

通过应用中心手动安装 1.0.13 包后（安装前已手动把包用户移出 www-data 组）：

| 检查项 | 结果 |
| --- | --- |
| 应用版本 | `appcenter-cli list` 显示 1.0.13 |
| 包用户组 | `id fn-reverseproxy` → `groups=901(AppUsers),712(www-data),974(fn-reverseproxy)`，即系统按包内 `config/privilege` 自动应用了 `join-groups` |
| 证书加载 | `/api/certs/status` → `total_certs: 7`、`permission_denied: 0`；日志 6 条 `Loaded cert for domain ...` |
| 结论 | 权限方案在真实升级链路上成立，不需要 root 运行，也不需要手工加组 |
