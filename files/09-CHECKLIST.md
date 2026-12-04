# 新设备移植检查清单

复制这份清单，逐项打勾。任何一项没确认，不要上机跑 exploit。

## 0. 安全与准备

- [ ] 这是你自己的设备，或已获得明确授权。
- [ ] 已备份重要数据；知道怎么进 recovery / 长按电源恢复。
- [ ] 已关闭系统自动更新（只改 `/data`）。
- [ ] 已确认不会写系统分区、不会刷 vbmeta、不会装 Magisk/KernelSU。
- [ ] host 侧有日志、有崩溃预算、有自动重试。

## 1. 指纹

- [ ] 运行 `01-fingerprint.sh`，保存输出。
- [ ] 记录 `uname -r`、`/proc/version` 的编译器版本和构建日期。
- [ ] 记录 `ro.boot.verifiedbootstate` / `flash.locked` / `vbmeta.device_state`。
- [ ] 记录 `getenforce`、`policyvers`。
- [ ] 记录 `perf_event_paranoid`、`kptr_restrict`、`dmesg_restrict`。
- [ ] 确认 `/dev/ashmem*` 是否有可读写节点。
- [ ] 确认 `/proc/config.gz` 是否可读；记录关键 CONFIG。
- [ ] 确认 `/proc/kallsyms`、`/proc/iomem`、`/proc/vmallocinfo` 是否可读。

## 2. 漏洞确认

- [ ] 内核版本在 GhostLock 修复点之前。
- [ ] `remove_waiter()` 仍用 `current`（源码或反汇编）。
- [ ] `CONFIG_FUTEX_PI=y`、`CONFIG_RT_MUTEXES=y`。
- [ ] 触发链函数没有被完全内联掉。
- [ ] `RANDOMIZE_KSTACK_OFFSET_DEFAULT` 关闭（或已考虑随机化影响）。

## 3. 内核镜像与符号

- [ ] 已确定这台设备的 `boot.img` 获取路线（设备直读 / 官方 OTA / 抓包 / 第三方 / 自编）。
- [ ] 已记录 token、下载 URL 的有效期，知道下次怎么重拿。
- [ ] 拿到和运行内核完全一致的 `boot.img` / `vendor_boot.img`。
- [ ] `linux_banner` 与 `uname -r` 逐字符一致。
- [ ] 已关闭系统自动更新，或知道更新后必须重新拉镜像。
- [ ] 解出内核，确认有内嵌 kallsyms 或 BTF。
- [ ] 提取 `_text`、`init_task`、`init_cred`、`init_user_ns`、`selinux_state`、`security_hook_heads`、`kmalloc_caches`、`ashmem_misc`、`nfulnl_logger`、`random_table`。
- [ ] 提取 CFI 跳板（`.cfi_jt`）。
- [ ] 提取 `task_struct` / `cred` / `selinux_state` / `rt_mutex_waiter` 偏移。
- [ ] 确认 `random_table` 里 `boot_id` 的下标和条目大小。

## 4. 写原语

- [ ] 算出 pselect 位移，或选定 tcp zerocopy / multicast。
- [ ] 位移在可行范围（0–15 可行，16–17 勉强，18+ 不行）。
- [ ] 已核对 carrier 的栈帧和 waiter 的相对位置。
- [ ] 已确认 waiter 10 个字能编码出所需值。
- [ ] 已在本地/模拟环境验证假 rbtree 能走到 `rb_erase`。
- [ ] 已用无害目标验证写原语。
- [ ] 侧写可控（目标在可控页，或 `rb_right=0`）。

## 5. KASLR

- [ ] 有可用的泄漏路线：perf、boot_id 指针重定向、KernelSnitch、simpleperf。
- [ ] 或能通过 physmap 别名拿数据符号。
- [ ] 已确认 `user_ns` 用 canonical 地址，不用别名。

## 6. SELinux

- [ ] 已确认 `selinux_state` 布局和 policy 指针偏移。
- [ ] 已确认 `CONFIG_SECURITY_SELINUX_DEVELOP` 是否开启。
- [ ] 已选方案：
  - [ ] 模块 + permissive_map
  - [ ] 直接改 permissive_map
  - [ ] 保 initialized 的 enforcing 叶写
  - [ ] initialized=0 窗口（确认 framework 死亡可接受）
- [ ] 已准备行为探针，不依赖 `getenforce`。
- [ ] 如果走 initialized=0，已确认 audit 洪水和 framework 死亡的代价。

## 7. 落地与稳定性

- [ ] 落地方式确定：page-cred / graft init_cred / 直接改 cred。
- [ ] graft 后侧写污染有修复方案（icfix / 回写）。
- [ ] victim 生命周期够长，后续链路能在退化前跑完。
- [ ] 有 settle 门，避开开机 fork 风暴。
- [ ] 有 panic 现场取证（pstore / console-ramoops）。
- [ ] 有 keeper / watchdog，崩溃后能恢复。
- [ ] 已做至少 1 小时稳定性测试；记录重启次数、丢 root 次数。
- [ ] 已记录残余 panic 概率和触发条件。

## 8. 发布前

- [ ] 序列号 → `<serial>`
- [ ] IP → `<phone-ip>` / `<host-ip>`
- [ ] 域名 → `<domain>`
- [ ] SSH key、adb key、easytier secret → 删除
- [ ] 应用包名如含用户名 → `com.example.rootapp`
- [ ] 已读一遍，确认没有个人/隐私信息。
