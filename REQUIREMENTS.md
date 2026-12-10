# 去广告模块：需求与验收清单

> 本文件是需求基准。任何偏离必须先在这里更新并获用户确认，不得自行取舍。

## 1. 原始需求（用户原话，不可改写）

1. 在 `/home/z/OthDisk/oth/Build/aosp` 源码中加入功能，**并集成到设置里**。
2. 功能：**hosts 改写 + 兼容 AdGuard 规则**的去广告模块。
3. 参考 `https://github.com/lzcm4624/NFGuard`，它是**基于 Linux 内核 NFQUEUE** 的。
4. **不要用 NFGuard 的界面**，要用**原生 Settings**。
5. 先出设计方案，不要直接做。
6. **任意 hosts IP 重定向需要**（不是只当黑名单）。

## 2. 已确认的界面决策（2026-12-07）

| 项 | 决定 |
|---|---|
| 规则源 | **独立页面**，不是对话框 |
| 添加规则源 | **手动输入 URL** |
| 入口 | 设置 → 网络和互联网 → **广告拦截** → **规则源** |

## 3. 交付要求

- 必须出 **zip**（卡刷包）。
- 改动涉及哪个分区就必须重打哪个分区；改 Settings 必须重打 `system_ext`，只给 `system.img` 视为未交付。
- 交付前核对：产物里确实包含当次改动。

## 4. 硬约束（用户明确要求，写入 `~/.dsh/AGENTS.md`）

1. 动手前先说明并等确认。
2. **任何偏离已确认需求的改动，必须先对齐**。
3. **不怀疑用户是否刷机**；功能不可用先当作我的代码/打包问题排查。

## 5. 当前进度

### 已完成
- `system/adblock` 核心库：hosts 任意 IPv4/IPv6 映射、AdGuard 子集、DNS A/AAAA/NODATA/NXDOMAIN 合成、TLS SNI / HTTP Host 解析（59 个单元测试通过）。
- `adblockd` 守护进程：NFQUEUE 队列、DNS 应答注入、TCP DNS 丢弃、控制 socket、配置加载。
- netd：`adblock_OUTPUT` 链与 OEM AIDL 方法。
- system_server：`AdBlockManagerService`、隐藏接口、规则文件管理。
- 规则源下载：HTTPS、ETag/Last-Modified、镜像回退、gzip、32 MiB 上限、原子替换、12 小时刷新。
- sepolicy、Settings 骨架页。

### 未完成（按优先级）
1. **规则源独立页面 + 手动 URL 录入 + 删除/启停/更新**（本次要做）。
2. 自定义放行 / 自定义拦截的录入界面。
3. 本地文件导入。
4. 自动更新开关与周期。
5. **adblockd 未能被 init 启动**（`init.svc.adblockd` 不存在，`/dev/socket/adblockd` 未创建）——根因待定，与刷机无关。
6. 出 zip。

## 6. 验收方式

- 设置里能进“广告拦截 → 规则源”，页面内可手动输入 URL 添加。
- 新源出现在列表中，可删除、可启停、可单独更新。
- 编译产物包含上述界面（`system_ext` 已重打）。
