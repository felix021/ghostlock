# 锁死 Bootloader 手机的内存提权：GhostLock 三例实战汇总

> 在线阅读：<https://felix021.github.io/ghostlock/>
>
> **项目状态（2026-12-05）**：荣耀 V30 Pro 已完整 root；Redmi 13C 5G（项目里旧称 Redmi 5C）基本完成；荣耀 X30 Max 仍是 WIP。
>
> 面向已经有一台 Bootloader 锁死、不能刷机、又想做本地安全研究的设备。
> 本文汇总三台真实设备的完整过程：荣耀 V30 Pro、荣耀 X30 Max、Redmi 13C 5G（项目里旧称 Redmi 5C）。
> 这里不提供“一键 root 工具”，重点是把从零推导的方法、每台设备的取舍、可复用的脚本和踩过的坑讲清楚，方便你为自己的设备重做一遍。
>
> **适用边界**：仅用于你自己的设备，或已获得明确授权的测试设备。内核提权实验可能触发 panic、重启、数据损坏，极端情况下变砖。所有操作先备份，先想清楚恢复路径。
>
> **隐私说明**：本文和附件中的序列号、IP、个人/内网域名、密钥、网络名一律用占位符或省略；文中出现的厂商固件 CDN 域名是公开技术信息。不要把你自己的设备标识、内网地址、私钥贴到公开仓库。

---

# 总论

## 0. 三台设备的结论

| 设备 | 状态 | 平台 / 内核 | 最终结果 | 主要路线 | 稳定性 | 值得参考的部分 |
|---|---|---|---|---|---|---|
| 荣耀 V30 Pro | **完整 root** | 麒麟 990 / 5.10.43 / HarmonyOS 4.2 | uid 0 + init 域 victim + shell 域 REPL + SELinux permissive | GhostLock + pselect 栈回收 + 页内凭据（page-cred）+ v30fix 模块 permissive_map | 每次重启由 host 自动重打；修掉 hkip 位图后连续 3 小时以上稳定 | 华为 hkip 绕过、模块加载、page-cred |
| 荣耀 X30 Max | **WIP** | 天玑 900 / 4.14.186 / Android 11 | root daemon：uid 0 + kernel 域 + 全 caps；SELinux 仍 Enforcing；framework 死亡，设备当无头服务器 | GhostLock 的 sched_setattr PI 写原语 + initialized=0 窗口 + oops 取 task + graft init_cred | 1 小时以上稳定；开机依赖 host；还不能当日常手机 | 无源码/boot.img 逆向、窗口取 task、initialized=0 的代价 |
| Redmi 13C 5G | **基本完成** | mt6835 / 5.15.194 / Android 15 | uid 0 + kernel 域 REPL + SELinux permissive | GhostLock + tcp_zerocopy 栈回收 + W1/W2 + 保留 initialized 的 enforcing 叶写 | 1 小时判据 PASS；重新 root 约 8% 概率 panic，残余问题未归零 | 现代 5.15、tcp zerocopy、稳定性工程 |

这三台设备的共同点：Bootloader 都锁死，系统分区不能碰，root 只能在内存里完成，重启即失效。它们用的是同一个漏洞 GhostLock（CVE-2026-43499），但“把漏洞变成可用的写原语”和“拿到 root 后怎么活下来”走了三条不同的路。

“全血 root”在本文里的定义：拿到 uid 0，能派生交互 shell，SELinux 放行到能正常用的程度，并且稳定运行至少 1 小时不重启、不丢 root。只拿到一个 uid 0 进程、几分钟就崩的，算半成品。

---

## 1. GhostLock 三分钟看懂

### 1.1 先解释几个词

- **futex**：Linux 上实现锁和条件变量的系统调用。用户态程序等一把锁时，会调用 `futex` 让内核把自己挂起。
- **PI**：优先级继承（Priority Inheritance）。高优先级线程等一把被低优先级线程持有的锁时，内核临时提高持有者的优先级，避免“优先级反转”。PI 相关的锁叫 rt_mutex。
- **waiter**：线程等锁时，内核在这个线程的内核栈上放一个结构体 `rt_mutex_waiter`，把它挂进锁的等待队列。线程栈是复用的，函数返回后这块内存会被下一次系统调用覆盖。
- **rbtree**：红黑树。内核用红黑树管理等待者，每个 waiter 里有 `tree_entry` 和 `pi_tree_entry` 两组树节点。
- **KASLR**：内核地址随机化。每次开机内核加载地址不同，exploit 要先把这个偏移（slide）算出来。
- **physmap / direct map**：内核把全部物理内存线性映射到一段虚拟地址。数据符号可以通过“链接地址 + 固定偏移”换算出物理页别名，不依赖 KASLR。
- **CFI**：控制流完整性。它检查间接调用的目标是否合法。GhostLock 只改数据，不劫持控制流，所以 CFI 不是硬墙。
- **SELinux**：Android 的强制访问控制。uid 0 只绕过 DAC，绕不过 SELinux；拿到 root 后通常还要让 SELinux 放行。
- **页凭据（page-cred）**：exploit 控制一页内存，在里面伪造一份 `struct cred`（内核记录 uid、gid、能力位的结构），再把当前进程的 `cred` 指针换成指向这一页。进程就成了 uid 0。

### 1.2 漏洞本体

`kernel/locking/rtmutex.c` 里的 `remove_waiter()` 原本是给“线程自己等锁失败后回滚”写的，所以它清理的是 `current`（当前线程）的 `pi_blocked_on`。但 `FUTEX_CMP_REQUEUE_PI` 会借这个函数替**另一个正在睡眠的线程**回滚。结果：

- 发起 requeue 的线程的 `pi_blocked_on` 被清掉；
- 真正等待的线程的 `pi_blocked_on` 还挂着，指向它自己内核栈上那个 waiter；
- 等待线程超时返回，栈帧回收，waiter 所在的内存被下一次系统调用复用；
- 之后任何一次优先级链遍历（例如对这个线程调用 `sched_setattr()`）都会顺着野指针走，把复用的栈内容当成红黑树节点。

时间线：这个 bug 2011 年就引入了（2.6.39）；修复补丁 2026 年 4 月进上游，5 月进 stable；2026 年 7 月公开分析和 PoC。2024 年之前构建的固件基本都带洞。

### 1.3 为什么能变成“任意写”

伪造的 waiter 被红黑树操作当成合法节点。`rb_erase` 在删除节点时会做两件事：

1. 主写：`*(P + 8) = rb_right`
2. 侧写：`*(rb_right) = P`

P 是伪造节点的父指针，`rb_right` 是伪造节点的右子指针。攻击者控制这两个值，就能对内核地址做 8 字节写，或者写一个内核指针。侧写无法避免，所以选目标时要让侧写落在自己控制的内存里，或者落在一个无害的位置。

`rb_right = 0` 时是干净的零写，没有侧写。很多“关 SELinux”“清标志位”的操作只需要零写。

### 1.4 真正的难点：栈回收

漏洞本身只负责留下一个悬空的 waiter。要让它变成可用的写原语，还得让“下一次系统调用”的栈缓冲区刚好覆盖 waiter 所在的位置。这个覆盖动作叫 **reclaim（回收）**，执行覆盖的系统调用叫 **carrier（载体）**。

三种常见的载体：

| 载体 | 原理 | 典型位移 | 难点 |
|---|---|---|---|
| `pselect` / `select` | `core_sys_select` 会把 `fd_set` 位图拷到内核栈 | V30 Pro = 6，X30 Max = 14 | 位图能编码的值有限；位移太大时要用 res-encode |
| `tcp_zerocopy_receive` | `getsockopt(TCP_ZEROCOPY_RECEIVE)` 把用户结构体拷到 `do_tcp_getsockopt` 的栈帧 | Redmi 的静态几何差 0xb8 | 帧深度和寄存器保存区会覆盖 waiter 的不同字段；有时存在未建模的 0xb0 帧 |
| multicast group filter | `setsockopt` 的组播过滤结构体拷到栈上 | 各机型不同 | 缓冲区通常只有 264 字节，常常差 8 字节够不到 |

位移 = `(waiter 地址 - carrier 缓冲区第 0 个字地址) / 8`。位移决定了 waiter 的 10 个字分别落在 `fd_set` 的哪一段，也决定了能不能把想要的值编码进去。

### 1.5 pselect 的栈布局

`pselect` 在内核栈上有 6 组 `fd_set`，每组 5 个 64 位字，共 30 个字：

```
输入位图（用户提供）        输出位图（内核回写）
in    0 .. 4              res_in   15 .. 19
out   5 .. 9              res_out  20 .. 24
ex   10 .. 14             res_ex   25 .. 29
```

waiter 的 10 个字是：

```
0  rb_parent_color
1  rb_right
2  rb_left
3  pi_tree_entry.rb_parent_color
4  pi_tree_entry.rb_right
5  pi_tree_entry.rb_left
6  task
7  lock
8  prio
9  deadline
```

- 输入位图是全局字 0–14，共 15 个字；waiter 有 10 个字，落在 `shift` 到 `shift+9`。
- 位移 ≤ 5 时，waiter 全落在输入位图里，可以直接写任意值（受 fd 位图语义限制）。
- 位移 6–7 时，只有最后的 `prio` / `deadline` 落到 `res_in`（全局字 15–16）。这两个字本来就要求 0，所以可以不编码；V30 Pro 的 shift=6 就是这样。
- 位移 8 以上，会有更多字落到 `res_in` / `res_out`。内核只会把“就绪的 fd”对应的位写 1，所以要预先安排每个 fd 的可读/可写状态，把想要的值“编码”成结果位图。这叫 **res-encode**。
- `res_ex` 段（25–29）内核不会写非零值，只能承载“值恰好为 0”的字。
- 可行性经验：位移 0–15 可行，16–17 勉强，18 以上不行（`lock` 会落进 `res_ex`，而 `lock` 必须非 0）。

---

## 2. 通用攻击流程

这一节是从三台设备的推导过程里抽出来的。拿到一台新设备，按顺序走。

### 2.1 第一步：只读指纹

先回答“这台机器有没有前提”。要采集：

- `uname -a`、`/proc/version`：内核版本、编译器版本、构建日期。
- `/proc/config.gz`：`FUTEX_PI`、`RT_MUTEXES`、`KALLSYMS`、`KALLSYMS_ALL`、`DEBUG_INFO_BTF`、`LTO`、`CFI_CLANG`、`CFI_PERMISSIVE`、`RANDOMIZE_BASE`、`VMAP_STACK`、`RANDOMIZE_KSTACK_OFFSET`、`MODULE_SIG`、`MODULE_SIG_FORCE`、`USER_NS`、`ASHMEM`、`CONFIGFS_FS`、`SECURITY_SELINUX_DEVELOP`。
- 启动属性：`ro.boot.verifiedbootstate`、`ro.boot.flash.locked`、`ro.boot.vbmeta.device_state`。
- SELinux：`getenforce`、`/sys/fs/selinux/policyvers`、`/sys/fs/selinux/enforce`。
- 设备节点：`/dev/ashmem*` 能否以读写方式打开，`/dev/binder`、`/dev/mali0`、`/dev/kgsl` 等。
- 内核可读性：`/proc/kallsyms`、`/proc/cmdline`、`/proc/iomem`、`/proc/buddyinfo`、`dmesg`、`/proc/vmallocinfo`。
- 性能开关：`perf_event_paranoid`、`kptr_restrict`、`dmesg_restrict`、`unprivileged_bpf_disabled`。
- 块设备：`/dev/block/by-name/boot` 能否读；能不能拿到 `boot.img`。

附件 `01-fingerprint.sh` 是一个只读采集脚本，按需改设备路径。

这一步的结论通常是三种：

1. 洞在，前提齐，可以继续；
2. 洞在，但缺关键入口（比如没有可写的 ashmem、没有 perf、拿不到内核镜像），要换路线；
3. 洞已经被补，或者内核版本已经过了修复点，放弃。

### 2.2 第二步：拿到内核镜像和符号

root 前读不到 `/proc/kallsyms`，所以符号和偏移要从镜像里离线拿。三个来源，按优先级：

1. **官方开源内核源码**：能编译出带 DWARF 的 `vmlinux`，结构体偏移最准。缺点是链接布局和出货镜像可能不同，绝对地址不能直接用。
2. **OTA 里的 `boot.img` / `vendor_boot.img`**：和运行内核同源，最权威。`boot.img` 里有压缩内核；`vendor_boot.img` 里可能有物理加载地址。
3. **设备上能读到的 `/proc/kallsyms`**（如果有 root 或权限没关）：直接拿运行时符号，最省事。

#### 为什么必须是“当前构建”的 boot.img

内核符号的相对偏移、栈帧大小、内联决策都跟构建绑定。同型号、不同 OTA 版本也可能不同。必须满足：

- 从 `boot.img` 解出的内核里，`Linux version ...` 这一行和设备的 `uname -r` **逐字符一致**。
- `linux_banner` 的构建日期、编译器版本对得上。
- 有条件时再对一遍 `_text` 附近几个函数的字节或符号顺序。

自编内核只能给结构体偏移和“近似”的栈布局。厂商没公开源码的驱动会改变链接顺序，绝对地址不能用。Redmi 项目就踩过这个坑：设备自动从 5.15.167 升到 5.15.194，之前按 5.15.167 算的帧大小全部作废，只能重新拉当前版本的 `boot.img`。

#### 四条获取路线

| 路线 | 做法 | 适用与代价 |
|---|---|---|
| 0. 设备直接读 | `adb exec-out dd if=/dev/block/by-name/boot`，或读 `boot_a` / `boot_b` | 最省事，但用户版系统上块设备通常是 `0600 root:root`，shell 读不了。三台设备全部失败 |
| 1. 官方 OTA 查询 | 用厂商 PC 助手或开源协议工具，带真机身份查更新，拿 `components[].url` | 最准确。需要手机在场、能拿到设备绑定的 token；服务器会强校验，PC 伪造不了 |
| 2. 抓包拿下载 URL | 手机走 HTTP 代理检查更新，代理日志里拿完整 URL，再在 PC 上下载 | 不需要 root。厂商可能只回“已是最新”，要改版本号重放；增量包和全量包要分清 |
| 3. 第三方固件站 | 东海、CFRoot、romdevelopers 等 | 只有旧版本。用构建串、`uname -v`、kallsyms 顺序比对，一致才能当近似 |
| 4. 厂商开源内核 | 下载 OSS 包，按出货 config 重编 | 只能给结构体偏移和近似布局；缺厂商驱动时链接顺序对不上 |

拿到 OTA 包之后，最后一步都是解包：

- A/B 分区（小米、MTK 新机）：`payload.bin` → `payload-dumper-go -p boot payload.bin`。
- 华为/荣耀旧格式：`UPDATE.APP` → `HuaweiUpdateExtractor` 或 `huawei_firmware_extractor.py`。
- `boot.img` → 按 header 解出 kernel（gzip / LZ4 / xz / zstd）→ `vmlinux-to-elf` 恢复内嵌 kallsyms；有 BTF 的再用 `bpftool` / `pahole` 导结构偏移。

#### 三台设备的实际门槛

| 设备 | 设备侧直接读 | 实际走通的路 | 主要坑 |
|---|---|---|---|
| 荣耀 V30 Pro | 失败，块设备 0600 | 手机 USB + HiSuite-For-Linux，真机 token 查 4.2.0.121 全量包 | 无手机路线全死；第三方没有 5.10 内核；token 设备绑定，URL 不固定 |
| 荣耀 X30 Max | 失败，`boot_a` / `boot_b` 0600 | 手机设代理抓 OTA URL → 下载 `.219` 全量包 → `payload-dumper-go` | 荣耀查询端点被地理限制；“最新完整包”实际是增量包；全量包要另找 |
| Redmi 13C 5G | 失败，块设备 0600 | 小米边缘 CDN + HTTP Range，只拉 `boot` / `vendor_boot` / `init_boot` 三个分区 | 主 CDN 对旧版本 403；`payload.bin` 是 STORED + ZIP64，要自己解析 manifest |

**V30 Pro（OXF-AN10 / 4.2.0.121 / 5.10.43）**

无手机路线基本都堵死：

- Team MT / Firm Finder 数据库 2021 年停更，OXF 最新只到鸿蒙 2 的 4.14 内核。
- `query.hicloud.com` 直查要真机 `updateToken`；拿一个确实存在的版本加假 token 去查，服务器照样回“无更新”。
- 老 CDN 的 `pub_13` 路径、TDS `:8180` 路径全 404。
- 第三方站点的“4.2.0.121”多是 Cert / OEMinfo / `.skb` 辅助文件，不是固件本体；AN00（V30 普通版）的包也不能直接给 AN10 用。
- Google Drive 镜像长期配额超限。

实际走通的是 **手机插 USB 一次 + HiSuite-For-Linux**（C# 工具，需要 .NET SDK）：

1. `ota-versions` 读出当前 base / CUST / PRELOAD 三元组。
2. 用 `ota-target-check` 伪装成 4.2.0.120 去查 4.2.0.121，响应里的 `components[].url` 就是 `update_full_base.zip` 直链。
3. 下载约 5.3 GB 的 zip，解出 `UPDATE.APP`（约 6.3 GB），再用 `HuaweiUpdateExtractor` 提取 `boot.img` / kernel。

协议细节：查询端点是 `query.hicloud.com/sp_ard_common/v2/CheckAndAuthorize.action`，80 明文端口也能用；`deviceId` / `updateToken` 由手机侧 HiSuite agent 签发（cmd453/454），和这台设备绑定，服务器强校验。**下载 URL 是动态的，没有固定地址**，所以别人拿不到你的链接，你也无法凭记忆重下。

补充：

- 官方 HiSuite 的“系统修复”会重刷手机，别用它取包。
- root 之后可以直接从 oeminfo 读 token，或把手机已经下到 `/data/update`、`/cache` 的包捞出来，不用再插电脑。
- `UPDATE.APP` 里还有 HHEE 的 stage-2 密文，`boot.img` 里没有；只做内核偏移的话，`boot.img` + `vmlinux` 就够了。

**X30 Max（KKG-AN70 / 5.0.0.219 / 4.14.186）**

设备侧 `dd` 失败：`boot_a` → `sdc63`、`boot_b` → `sdc64`，节点都是 `0600`。官方开源内核能下，但 `CONFIG_MTK_COMBO` 对应的 connectivity 源码缺失，重编出来的链接顺序和出货镜像对不上，绝对偏移不能用。

荣耀的 OTA 查询端点 `query.hihonorcloud.com` 从主机、Mac、新加坡代理都连不上（502 / SSL_ERROR_SYSCALL），实际可用的查询端点是 `update.platform.hihonorcloud.com`，固件 CDN `update-mobile.hihonorcdn.com` 可以直连。

实际走通的是 **手机设代理 + 抓 URL + PC 下载**：

1. Mac 上起一个记录请求行的 HTTP 代理，手机 `adb reverse` 到 Mac，再把全局 `http_proxy` 指过去。
2. 手机上点“检查更新”，代理日志里拿到带 token 的完整请求和包 URL。
3. 下载全量包，解 `payload.bin`，`payload-dumper-go -p boot payload.bin` 得到约 32 MB 的 `boot.img`，再 `unpack_bootimg.py` 解 kernel，`vmlinux-to-elf` 恢复符号。

最大的坑是 **“下载最新完整包”给的是增量包**：405 MB，`payload.bin` 里 `boot` 标了 `(delta)`，需要 `.219` 的基准才能重建；`.221` 的增量对跑 `.219` 的机器没用。真正的全量包是 `update_full_combine.zip`（5,212,204,043 字节，`VERSION.mbn` = `KKG-AN70 5.0.0.219(C00E29R4P2)`），和运行版本逐字符对上。本次可用的直链是：

```text
http://update-mobile.hihonorcdn.com/TDS/data/files/p1/s15/G301/g173/v693928/f1/full/update_full_combine.zip
```

CDN 路径会过期，下载后以 `VERSION.mbn` 和运行版本比对为准。第三方站只有 `.149` / `.160`，且不要为了拿包去刷旧版，有防回滚。

**Redmi 13C 5G（air / 2.0.210 / 5.15.194）**

设备侧同样读不了：`/dev/block/by-name/boot` 不存在，`boot_a` → `sdc31`、`boot_b` → `sdc59`，节点 `0600`。

小米主 CDN `bigota` / `hugeota` 对旧版本返回 403，但边缘节点 `cdnorg.d.miui.com` 还活着（206，支持 `Accept-Ranges`）；`bn.d.miui.com` 和新加坡 aliyuncs OSS 也可用。当前版本的包名是：

```text
https://cdnorg.d.miui.com/OS2.0.210.0.VGQCNXM/air-ota_full-OS2.0.210.0.VGQCNXM-user-15.0-44d4eb6359.zip
```

整包约 4.7 GB，但不用全下：

1. `payload.bin` 在 zip 里是 **STORED（未压缩）+ ZIP64**。
2. 解析 zip 中央目录，再解析 payload 的 `CrAU` manifest（protobuf：field 1 = 分区名，field 2 = data_offset，field 3 = data_length）。
3. 只对 `boot` / `vendor_boot` / `init_boot` 三个分区的数据段发 HTTP Range 请求，合计约 48 MB。
4. 按 manifest 的压缩类型做 XZ / BZ 解压，重建出三个 img。

项目里用 `extract_partitions.py` 做了这件事，没有下载整包。校验方式：`boot.img` 里的 kernel 是 LZ4 legacy，解出 ARM64 Image 后，内核构建串 `5.15.194-android13-8-00019-gf4321180a397-ab15212794` 必须和设备 `uname -r` 逐字符一致。

Redmi 的教训是 **系统会自动更新**：`ota_disable_automatic_update=1` 单独设了也拦不住 MIUI，必须把 `com.android.updater` 从 user 0 卸载；否则今天拉好的 `boot.img`，明天设备升了版本就对不上。

`extract_partitions.py`（Redmi 的 Range 提取）和 `unpack_bootimg.py`（X30 的 boot 解包）都是百来行 Python，不在附件里；逻辑就是上面列的几步，可以按同样思路自己写。

拿到镜像之后，从里面提取：

- `_text`、`init_task`、`init_cred`、`init_user_ns`、`selinux_state`、`security_hook_heads`、`kmalloc_caches`、`anon_pipe_buf_ops`、`ashmem_misc`、`ashmem_fops`、`configfs_*`、`nfulnl_logger`、`random_table`、`boot_id`。
- CFI 跳板：`.cfi_jt` 符号。函数指针要换成跳板地址，否则 CFI 会拦。
- 结构体偏移：`task_struct` 的 `cred` / `real_cred` / `comm` / `pi_lock` / `pi_waiters` / `pi_top_task` / `pi_blocked_on`；`cred` 的 uid/gid/caps/security/user/user_ns；`selinux_state` 的 enforcing/initialized/policy 指针；`rt_mutex_waiter` 的字段；`configfs_buffer`。
- sysctl 表：`random_table` 里 `boot_id` 是第几项，每个条目多大，数据指针在哪个偏移。

附件 `03-img_offsets.py` 可以从 `System.map` 和重定位表里整理相对 `_text` 的偏移，并打印 `random_table` 的条目。它原本是为 4.14 写的，换内核时注意 `struct ctl_table` 的步长可能变。

### 2.3 第三步：算 pselect 位移，选回收路线

附件 `02-pselect_shift.py` 是一个反汇编脚本：给定 `vmlinux`、`llvm-objdump`、`llvm-nm`，它会找 `sys_pselect6 → core_sys_select` 的 `stack_fds` 位置，以及 `sys_futex → do_futex → futex_wait_requeue_pi` 里 `rt_waiter` 的位置，算出位移。

算出来之后：

- 0–5：纯位图模式，最简单。
- 6–7：只有 `prio` / `deadline` 落到 `res_in`，保持 0 即可，不需要完整的 res-encode。
- 8–15：需要 res-encode。要重写编码器，支持“输入位图 + 结果位图”多源编码。
- 16–17：勉强可行，要求 `prio` / `deadline` 恰好为 0。
- 18 以上：pselect 这条路走不通，换 tcp zerocopy 或 multicast。

如果 pselect 不可行，不要硬改常量。先确认 carrier 的栈帧和 waiter 的相对位置，再决定换哪条路。

### 2.4 第四步：泄漏 KASLR

常见路线：

1. **perf 路线**：`perf_event_open` 采样内核 IP，或者用 perf 的寄存器采样泄漏 task。要求 `perf_event_paranoid` 足够低。
2. **boot_id / sysctl 指针重定向**：用写原语把 `random_table[boot_id].data` 指向一个存有内核指针的全局变量（例如 `nfulnl_logger` 的地址），再读 `/proc/sys/kernel/random/boot_id`，把指针当 UUID 读出来。这条路线需要一个可用的写原语，适合“先有写、再泄漏”的 bootstrap。
3. **KernelSnitch**：利用 futex 哈希碰撞的时序侧信道泄漏 `mm_struct` 地址，不依赖 perf。速度慢，但能在 app 沙箱里用。
4. **simpleperf**：`simpleperf record -e cpu-clock:k` 采样内核 IP，和本地 `vmlinux` 的符号表比对，算出 slide。X30 Max 用的就是这条。

如果只是想拿数据符号，优先用 physmap 别名：很多数据符号的物理页在 direct map 里地址固定，公式通常是：

```
alias = link_addr - PAGE_OFFSET + phys_offset
```

V30 Pro 的具体公式是 `alias = link - 0xffffffc010000000 + 0x80000`。每台机器的 `PAGE_OFFSET` 和 `phys_offset` 不同，必须从 `vmlinux`、`/proc/iomem` 或 `vendor_boot.img` 里确认。

注意：`cap_capable` 这类函数会比较 `user_ns` 指针是否等于 `init_user_ns`。physmap 别名指向同一块物理页，但指针值不同，比较会失败。所以伪造 cred 时，`user_ns` 要用真实的 canonical 地址，不能图省事用别名。

### 2.5 第五步：构造写原语

写原语的输入是一个伪造的 waiter 页，里面包含：

- 假的 `rt_mutex`：`wait_lock`、`waiters.rb_node`、`waiters.rb_leftmost`、`owner`。
- 假的 waiter：`tree_entry`、`pi_tree_entry`、`task`、`lock`、`prio`。
- 假的 task：`pi_lock`、`pi_waiters`、`pi_top_task`、`pi_blocked_on`。

目标是让 `rt_mutex_adjust_prio_chain` 走到 `rb_erase` 的 boost 分支，执行主写和侧写。不同内核版本、不同厂商补丁会改这个函数的形状，必须对着 `vmlinux` 反汇编核对。

验证写原语时，先写一个“无害且可观察”的目标，例如：

- 写 `selinux_state` 的 enforcing 字节，看 `getenforce` 或行为探针是否变化；
- 写某个进程的 `comm`，看 `/proc/<pid>/comm` 是否变化；
- 写一个只读地址，故意触发 oops，从 panic 现场读寄存器（这是 X30 Max 用来泄漏 task 的办法）。

不要一上来就写 `cred`。写错目标会直接把调度器或文件系统打崩。

### 2.6 第六步：落地 root

三种落地方式：

| 方式 | 做法 | 优点 | 缺点 |
|---|---|---|---|
| page-cred | 在可控页里伪造完整 `struct cred`，把 `task->cred` 指过去 | 不改全局 `init_cred`，副作用小；可以带 SELinux SID | 需要一页可控内存和较长的生命周期；cred 页要能长期驻留 |
| graft init_cred | 把 `task->cred` 直接写成 `init_cred`，fork 子进程 | 简单，一次写就能让子进程 uid 0 + 全 caps | 侧写会污染 `init_cred`；子进程的 SELinux 域变成 kernel，enforcing 下几乎不能用 |
| 直接改 cred 字段 | 用写原语把当前 cred 的 uid/gid/caps 改成 0 | 不需要伪造整页 | 要多次写，容易踩到 hkip 或审计；SELinux 域不变 |

V30 Pro 用 page-cred；X30 Max 用 graft init_cred；Redmi 也是 graft init_cred（通过 LSPrivilege 的 W2）。

graft 之后要立刻处理侧写污染。X30 Max 的做法是 `icfix`：用 `P = init_cred - 4`、`rb_right = 0` 的零写，把 `init_cred + 4`（uid）恢复成 0。这个修复必须在 graft 生效后 0.3 秒内完成，而且要用预先建好的 L，现场新建 L 要 3 秒，来不及。

### 2.7 第七步：SELinux 和后续服务

见下一节。

---

## 3. SELinux 的四种处理方式

拿到 uid 0 只是第一步。Android 上真正决定“能不能用”的是 SELinux。三台设备分别用了不同办法，值得放在一起比较。

### 3.1 方式 A：内核模块 + permissive_map（V30 Pro）

思路：不改 `selinux_state` 的 enforcing 字节，而是复制 `policydb` 开头 632 字节（够到 `permissive_map` 和 `highbit`），把 `permissive_map` 指向一份“所有域都置 1”的 ebitmap 节点链，然后把 `selinux_state` 的 policy 指针换成这份副本。这样 `initialized` 仍是 1，SID 和上下文转换、exec 切域、新文件打标都正常，只是每次权限检查都带 permissive 放行。

V30 Pro 把这个逻辑做进一个极小的内核模块 `v30fix2.ko`。模块不依赖内核头文件，只用 direct-map 别名地址，在 `init` 里：

1. 把 HKIP 的 uid/gid 根位图全部填 1，防止后续 `setfsuid` 触发 HKIP 的 BUG；
2. 复制 632 字节的 SELinux 策略；
3. 构造一个覆盖所有域的 ebitmap 节点链；
4. 把副本的 `permissive_map` 指向这条链；
5. 把 `selinux_state + 0x50` 的 policy 指针换成副本；
6. 清掉启动时在 enforcing 下缓存的 AVC 拒绝项。

关键点：**不要碰 `selinux_state + 8` 的 enforcing 指针**。在 V30 Pro 上，这个指针指向华为 hypervisor 保护的内存，手动改会触发三种深砖：NULL storm、repoint 到受保护池、repoint 到 `.data`。三次都失败，其中一次连 `adb reboot` 都卡死，只能物理长按电源。

模块加载本身也有坑。V30 Pro 的 init 域本来就有 `module_load(vendor_file)` 权限和 `sys_module` capability，之前 `finit_module` 报 EPERM 的原因是模块文件在 `/tmp`，标签是 `shell_data_file`。解决办法是用 loop 设备挂一个 ext4 镜像，挂载时加 `defcontext=u:object_r:vendor_file:s0`，让 `.ko` 带上 `vendor_file` 标签。另外出货内核 `sig_enforce=1`，要先把它踢成 0（mode-10 零写），再加载模块。

`finit_module` 的 errno 很好用：

| errno | 含义 | 处理 |
|---|---|---|
| 1 | EPERM，`module_load` 被拒 | 检查文件标签和 enforcing |
| 129 | EKEYREJECTED，签名强制 | 先踢 `sig_enforce` |
| 17 | EEXIST，同名模块已加载 | 视为成功 |
| 8 | ENOEXEC，模块格式不对 | 检查 section 顺序和 vermagic |

### 3.2 方式 B：直接改 permissive_map（没有模块时）

和方式 A 一样，只是没有内核模块，改用写原语直接改策略副本。难点是找到策略库的可写副本。4.14 的 `selinux_state.ss.policydb` 是内嵌结构，不是指针；5.10 是指针。偏移和字段布局要从 BTF 或 DWARF 里量。

X30 Max 的出货内核开了 `MODULE_SIG_FORCE`，没有厂商私钥，模块这条路直接堵死，所以它只能考虑直接改。但它最终没有走 permissive_map，而是用了下面更粗暴的方式。

### 3.3 方式 C：保留 initialized 的 enforcing 叶写（Redmi）

Redmi 的做法最省事：用写原语把 `selinux_state` 开头的 8 个字节写成“enforcing = 0，但 initialized 仍然是 1”。

`selinux_state` 的开头布局是：

```
+0  enforcing
+1  checkreqprot
+2  initialized
+3.. policycap[]
```

一次 8 字节零写会把 `initialized` 也清 0，后果很严重：SELinux 进入“策略还没加载”的状态，`security_sid_to_context` 对未知 SID 返回 -EINVAL，binder 事务开始报 -22，system_server 和 zygote 在几分钟内死掉，然后触发华为的 `hang_detect` 重启。

Redmi 的修法是改成 **leaf=0 的值写**：写入的值是 `page_base + 0x100`。这个值的字节 0 是 `0x00`（enforcing = 0），字节 2 取自 `page_base` 的 bits[16:23]，必须为奇数，`initialized` 才能保持 1。页对齐后 `page_base + 0x100` 的低 16 位是 `0x0100`，所以字节 2 完全由页地址决定，不能假设任意页都行；实现里用 `payload_write_layout_accepts_page` 这类门，条件等价于 `((page_base >> 16) & 1) == 1`，不满足就重新喷一页。这样一个 8 字节写同时做到“关 enforcing”和“保 initialized”。这个改动是 Redmi 从“root 后约 6 分钟必 hang”变成“稳定 1 小时”的关键。

### 3.4 方式 D：initialized=0 窗口（X30 Max）

X30 Max 用的是最激进的方式：直接把 `selinux_state.initialized` 写 0，让 `security_compute_av` 走 allow-all 分支。这个窗口能让你读 `dmesg`、执行 root 操作，但它有两个致命副作用：

1. **audit 洪水**：窗口期每秒产生大量 audit 记录，`audit_lost` 能到千万级，把 system_server 拖死。
2. **framework 必死**：`initialized = 0` 时，zygote fork 应用会调用 `selinux_android_setcontext`，SID 转上下文失败，JNI 抛 FatalError，zygote abort，system_server 和所有 app 跟着死。

X30 Max 的缓解手段：

- setup 阶段先把 `audit_enabled` 写 0，减少 audit 洪水；
- 用 `panic_on_oops`、`mrdump` 等开关把 oops 的影响压下去；
- 接受“设备变成无头服务器”，不再指望 UI 和 app。

这条路适合“只要 root 做服务器”的场景。要当日常手机用，必须回到方式 A/B/C。

### 3.5 怎么验收 permissive

不要只信 `getenforce`。V30 Pro 的 fw121 内核把 `getenforce` 编译成了常量打印机（反汇编是 `mov w0,#1; ret`），永远输出 Enforcing。Redmi 的 `getenforce` 是正常的，但也不能只看它。

可靠的验收是行为探针：

```sh
mount -t tmpfs tmpfs /data/local/tmp/probe
mknod /data/local/tmp/probe/null c 1 3
exec 3<>/dev/net/tun
chcon u:object_r:shell_data_file:s0 /data/local/tmp/probe 2>/dev/null
```

四个里有一个成功，就说明 SELinux 确实放行了。再配合 `/proc/modules` 里有模块、`/sys/fs/selinux/enforce` 的原始值、日志里没有新的 avc denied，交叉确认。

---

## 4. 三机方案对比总表

| 维度 | V30 Pro | X30 Max | Redmi 13C 5G |
|---|---|---|---|
| SoC | 麒麟 990 | 天玑 900 / MT6877 | mt6835 / Dimensity 6100+ |
| 内核 | 5.10.43 | 4.14.186+ | 5.15.167 → 5.15.194 |
| Android | HarmonyOS 4.2 | Android 11 / Magic UI 5 | Android 15 |
| 写原语 carrier | pselect，shift 6 | sched_setattr PI 链 + oops 窗口 | tcp_zerocopy，静态几何差 0xb8 |
| KASLR | perf 快路；非 perf 两条路都断，最后用 `W2_PC_NO_KASLR` + 读 `cred->user_ns` | simpleperf 采样内核 IP | 内嵌 kallsyms + slide 锚点 |
| 落地方式 | page-cred（伪造整页 cred，SID=1） | graft `init_cred` + `icfix` | graft `init_cred`（W2） |
| SELinux | v30fix 模块 + permissive_map | initialized=0 窗口，framework 死 | 保 initialized 的 enforcing 叶写 |
| root 身份 | uid 0 + kernel SID → K1 转 init 域 → shell 域 REPL | uid 0 + kernel 域 daemon | uid 0 + kernel 域 REPL |
| framework | 活着；早期曾观察到 DFX 随机重启，修掉 hkip 位图后连续 3 小时以上稳定 | 死亡，设备无头 | 活着 |
| 稳定性 | host keeper 每次重启重打 | 1 小时+ 稳定 | 1 小时判据 PASS；重打约 8% panic |
| 自动化 | host 侧 keeper / watchdog / 落地 daemon | host 侧 systemd user + adb 隧道 + root_daemon | host 侧 keeper / watchdog / chroot / easytier |
| 最大难点 | hkip 位图、enforcing 指针受保护、模块标签 | 没有 perf task 泄漏、oops 后 WDT 复位、audit 洪水 | 栈几何的 0xb0 位移、reclaim 概率、fork 抢 slab |

---

## 5. 移植到新设备的检查清单

把下面每一项都打勾，再上机。

### 5.1 漏洞与内核

- [ ] `remove_waiter()` 仍然用 `current`，没有打修复补丁。看源码或反汇编。
- [ ] `CONFIG_FUTEX_PI=y`、`CONFIG_RT_MUTEXES=y`。
- [ ] 内核版本在修复点之前。不同 stable 分支的修复点不同，要查清楚。
- [ ] 触发链上的函数没有被完全内联掉。ThinLTO / full LTO 会改变函数形状，必须看 `vmlinux`。
- [ ] `CONFIG_RANDOMIZE_KSTACK_OFFSET_DEFAULT` 是否关闭。开着会让栈回收变成概率游戏。

### 5.2 入口与符号

- [ ] 能打开一个可用的 ashmem 节点（`/dev/ashmem<boot_id>`）。
- [ ] `configfs` 可挂载、可读写，或者有别的 fops 可以借用。
- [ ] `perf_event_paranoid` 足够低，或者有非 perf 的 KASLR 泄漏路线。
- [ ] 能拿到 `boot.img` / `vendor_boot.img`，且 `linux_banner` 和 `uname -r` 逐字符一致。
- [ ] 已确认这台设备的获取路线（设备直读 / 官方 OTA / 抓包 / 第三方 / 自编），以及 token、URL 会不会过期。
- [ ] 已关闭系统自动更新，或至少知道每次更新后要重新拉 `boot.img`。
- [ ] 镜像里有内嵌 kallsyms 或 BTF；没有的话要自编内核拿 DWARF。
- [ ] 已提取 `task_struct`、`cred`、`selinux_state`、`rt_mutex_waiter` 的字段偏移。
- [ ] 已确认 CFI 跳板地址；需要函数指针时换成 `.cfi_jt`。

### 5.3 写原语

- [ ] 已算出 pselect 位移，或选定 tcp zerocopy / multicast 并核对几何。
- [ ] 已确认 waiter 的 10 个字能编码出所需的值。
- [ ] 已在本地或模拟环境验证假 rbtree 能走到 `rb_erase`。
- [ ] 已用“无害目标”验证写原语，不崩。
- [ ] 已处理侧写：目标选在可控页，或选 `rb_right=0` 的零写。

### 5.4 SELinux

- [ ] 已确认 `selinux_state` 的布局：enforcing、initialized、policy 指针在哪个偏移。
- [ ] 已确认 `CONFIG_SECURITY_SELINUX_DEVELOP` 是否开启。没开时 `enforce` 文件可能写不动。
- [ ] 已选好 permissive 方案：模块、permissive_map、保 initialized 叶写、还是 initialized 窗口。
- [ ] 已准备行为探针，不依赖 `getenforce`。
- [ ] 如果走 initialized=0，已确认 framework 死亡可接受，并准备好 audit 关闭。

### 5.5 稳定性与运维

- [ ] 有 pstore / console-ramoops 取 panic 现场的路径。
- [ ] 有崩溃预算和自动重试，不会无限重启。
- [ ] 有 host 侧 keeper / watchdog，设备重启后能自动恢复。
- [ ] 已关 OTA（只改 `/data`），防止自动更新把漏洞补掉。
- [ ] 已确认 RAM-only：不碰系统分区、不刷 vbmeta、不装 Magisk / KernelSU。
- [ ] 已脱敏序列号、IP、域名、密钥，再考虑公开。

---

# 分论

## 6. 案例一：荣耀 V30 Pro（麒麟 990 / 5.10.43）

### 6.1 设备与约束

- 型号 OXF-AN10，麒麟 990，HarmonyOS 4.2.0.121，内核 5.10.43。
- `boot.img` 来自 HiSuite-For-Linux + 真机 token 拉的全量包，细节见 2.2。
- Bootloader 永久锁定，系统分区只读，dm-verity 和华为的完整性保护全程开启。
- 华为 CFI、hkip/HHEE hypervisor 都在，且没有关闭。
- 硬约束：
  - 不 remount 任何系统分区，不刷 vbmeta，不装 KernelSU / Magisk；
  - 不手动踢 `selinux_state + 8` 的 enforcing 指针；
  - `getenforce` 是假的，验收用行为探针；
  - `adb tcpip` 会重启 adbd，杀掉 adbd 派生的整棵进程树，所以必须在落地前做；
  - `/data/misc/adb/adb_keys` 只能追加，不能覆盖，否则会把 host 锁在 USB 外。

### 6.2 方案总览

```
落地 page-cred victim（uid 0，kernel SID）
  → K1：victim 从 kernel 域转到 init 域
  → spawn uid-0 loop（shell 域 REPL）
  → Scheme A：加载 v30fix2.ko
      pload 镜像 → creat /cache/v30fix.ext4 → imgopen fd 1000
      → loopset → mkdir + label → mount defcontext=vendor_file
      → kick sig_enforce（mode-10）→ finit_module
  → v30fix：permissive_map + 清 AVC + 填 hkip 位图
  → 固定 adb TCP 5555
  → dropbear / easytier / Debian chroot
```

### 6.3 写原语与 page-cred

V30 Pro 用 pselect 作为 carrier，位移是 6。waiter 的 10 个字落在 `fd_set` 的输入位图和输出位图里，用 res-encode 编码出需要的主写和侧写。

落地流程：

1. 用 perf 快路泄漏当前进程的 `task_struct`，或者用 mm leak + KernelSnitch 慢路。
2. 让 victim 调用 `unshare(CLONE_NEWUSER)`，把自己加进 hkip 的用户命名空间白名单。不做这一步，hkip 会在下一次 `prepare_creds` 时 BUG。
3. 在可控页里伪造 `struct cred`：
    - uid / gid / euid / egid / fsuid / fsgid 全 0；
    - `cap_permitted` / `cap_effective` / `cap_bset` 全 1；
    - `security` 指向一个 `task_security_struct`，SID = 1（kernel 域）；
    - `user` / `user_ns` 用真实的 canonical 指针，不能用 physmap 别名。
4. 用写原语**先写 `task + 0x7f8`（`real_cred`），再写 `task + 0x800`（`cred`）**，都指向伪造页。顺序不能反：`commit_creds()` 里有 `BUG_ON(task->cred != task->real_cred)`，只写 `cred` 的话，victim 下一次 exec / setuid 会在几十毫秒内 BUG。两脚都落地后，victim 自己可以正常 exec；fork 出来的子进程也会从 `cred` 复制到 uid 0。
5. 轮询 `getuid()`，变成 0 就成功。

坑：

- **victim 会退化**：落地后 4–5 分钟内可用，之后 cred 可能退化。后续链路要在这之前跑完。
- **第一次跑最容易成功**：fresh boot 的第一次运行，SLUB 的 `cpu_partial` 基线最干净。同一 boot 第二次以后，prep 创建的大量子进程会把基线搅乱。
- **slab gate**：如果 drain + spray 之后 mm_struct 的 slab 没有真正 discard 到 buddy，kick 一定落空，还可能 panic 1/6。直接跳过这一发，换新 session。
- **kick oracle**：`sched_setattr` 耗时 0–1ms 表示写落地；2–4ms 是走到了别的对象；18–39ms 是更深的错误路径。这个信号比 `getuid()` 更快。
- **非 perf 路线**：app 沙箱会挡 `perf_event_open`。V30 Pro 最终用 `W2_TASK_FROM_PERF=0` 的慢路，配合 `W2_PC_NO_KASLR=1` 跳过 KASLR，再用 session read 读 leak 进程的 `cred->user_ns`。这条路真机验证过。

### 6.4 HKIP：真正会导致重启的东西

V30 Pro 上最容易被误判的是“self-reboot”。现象是 root 起来一段时间后手机自己重启，日志里没有明显的 kernel panic。TEE 会话拒绝只是表象，根因在华为 HKIP 的 anti-root 检查：

```
hkip_check_xid_root -> BUG at hhee/hkip/critdata.c:187
Call trace: prepare_creds -> __sys_setfsuid -> ...
```

机制：每个 task 有一个 xid（`task + 0x640`）。`hkip_check_xid_root` 在 `prepare_creds` / `copy_process` 里跑，拿 xid 去查两张位图 `hkip_uid_root_bits` / `hkip_gid_root_bits`。落地把 uid/gid 0 直接写进 cred，`setfsuid()` 只白名单了 uid 位，没白名单 gid 位。下一次 `prepare_creds()` 看到 gid 0 但没有 gid 位，就 BUG。

修法落在数据层：把两张位图全部填 1，让所有 xid < 0x8000 都读成“已白名单”。位图在 direct map 里，是普通可写内存，不需要 flush I-cache。

另外，`selinux_state + 8` 这个**指针字段本身**在普通内核数据区，可以写；它指向的 1 字节 enforcing 值在华为 pmalloc 保护池里，EL1 改页表为只读、EL2 的 HHEE 再做一层只读，手动改必砖。`+0x50` 的 policy 指针指向 vmalloc 区的 policydb，不在那个窄保护池里，所以模块可以复制一份、改 `permissive_map`，再替换指针。permissive 只能由模块在内核上下文里做。

### 6.5 permissive_map 模块

`v30fix2.ko` 的核心逻辑（附件 `04-permissive_map.c` 有注释版）：

```c
/* 1. 先把 HKIP 的 uid/gid 根位图填 1 */
for (i = 0; i < 0x1000; i += 8)
    *(u64 *)(HKIP_UID_BITS + i) = ~0ull;
for (i = 0; i < 0x1000; i += 8)
    *(u64 *)(HKIP_GID_BITS + i) = ~0ull;

/* 2. 复制 policydb 开头 632 字节，替换 permissive_map */
memcpy(perm_policy, (void *)pol, 632);
*(u64 *)(perm_policy + 568) = (u64)&perm_nodes[0];  /* ebitmap node */
*(u32 *)(perm_policy + 576) = N_NODES * 384;        /* highbit */
*(u64 *)(SELINUX_STATE + 0x50) = (u64)perm_policy;

/* 3. 清掉启动时缓存的 AVC 拒绝 */
...
```

模块加载成功后，`/proc/modules` 里有 `v30fix2` 就算成功。`getenforce` 仍然显示 Enforcing，这是正常的，因为 enforcing 字节没动。

### 6.6 关键地址与偏移

以下是 V30 Pro fw121 的具体值，只适用于这个固件。换设备必须重算。

| 符号 | direct-map 别名 |
|---|---|
| `sig_enforce` | `0xffffff80038b4858` |
| `selinux_state + 8`（enforcing 指针） | `0xffffff8003e93af0`（禁止踢） |
| `checkreqprot + policycap` | `0xffffff8003e93af8` |
| pmalloc 保护池（enforcing 字节所在） | `0xfffffffe87ff0000` – `0xfffffffe8fff0000` |
| enforcing 字节 | `0xfffffffe87ff0ff8` |
| `module_layout` CRC | `0xa26e1e6f`（2725125743） |

physmap 别名公式：

```
alias = link - 0xffffffc010000000 + 0x80000
```

结构体：`task_struct.real_cred` 在 `+0x7f8`，`cred` 在 `+0x800`；`selinux_state` 大小 0x78，布局和通用内核不同：`+0` initialized，`+8` enforcing 指针（指向保护池里的 1 字节），`+0x10` checkreqprot，`+0x11..+0x16` policycap，`+0x50` policy 指针。不要把它当成“`+0` 是 enforcing”来写。

### 6.7 host 侧自动化

V30 Pro 的 host 侧是一套 keeper / watchdog：

- `v30-auto.sh`：每 2 分钟巡检。loop 活着就只保服务；loop 死了但 victim 还在，就重新拉 loop；victim 也没了，就跑落地 daemon。
- `v30-watchdog.sh`：60 秒巡检，检测半挂/掉线，必要时 `adb reboot`。
- 落地 daemon：等 uptime 超过 480 秒再落地，避免开机风暴；落地后写 verdict 文件。
- `v30-root-loop.sh`：K1 → spawn loop → permissive。
- `v30-permissive.sh`：幂等的 Scheme A 链路。
- `v30sh.sh`：REPL 前端，负责端口探测和命令转发。

两个容易踩的时序：

1. **`adb tcpip` 必须在落地前**。它重启 adbd，会杀掉 adbd 派生的进程树，victim、loop、dropbear、easytier 全在里面。落地后再做，等于自己把刚起来的 root 杀掉。
2. **victim 死亡的真凶是 adb 会话关闭，不是 cred 退化**。用 `setsid` 把落地进程从 adb 会话里脱出来，否则脚本一退出，进程树就被回收。

### 6.8 结果与遗留

**状态：完整 root。** 目标里的 uid 0、可交互 shell、SELinux permissive、1 小时以上稳定都达到。

- 全血 root 达成，host 每次重启自动重打。
- 早期曾观察到 permissive 后约 13–27 分钟出现华为 DFX 干净重启（`dfx_pm_system_reset`）。后来用 pstore 的 call trace 纠正了 self-reboot 的主因：`hkip_check_xid_root` 的 gid 位图 BUG；TEE/DFX 失联是当时的误判。把两张位图填满后，实测连续 3 小时以上（uptime 11366 秒）稳定。
- 如果仍然遇到干净重启，先看 pstore 里是不是 `dfx_pm_system_reset`，再确认 HKIP 位图有没有漏填；不要把两种重启混成一个原因。
- APK 产品化做了倒计时、失败熔断、su 授权管理，但 app 域的 seccomp / binder / cpuset 会扰动 exploit 时序，最后走的是 adbd-TCP + shell 域落地。

---

## 7. 案例二：荣耀 X30 Max（天玑 900 / 4.14.186）

### 7.1 设备与约束

- 型号 KKG-AN70，天玑 900 / MT6877，Android 11 / Magic UI 5.0.0.219，内核 4.14.186。
- `boot.img` 从 `.219` 全量包的 `payload.bin` 里提取，细节见 2.2。
- Bootloader 锁定，出货内核 `MODULE_SIG=y` + `MODULE_SIG_FORCE=y`，没有厂商私钥，内核模块这条路堵死。
- 没有华为 hkip 主体，只有 early rodata 保护；`selinux_state` 里没有 enforcing 字段（`CONFIG_SECURITY_SELINUX_DEVELOP` 没开）。
- `KALLSYMS_ALL` 关，数据符号读不到；`perf_event_paranoid=-1`。
- 有华为血统的 `HW_XRECLAIMER`、`HW_ROOT_SCAN`、`HUAWEI_PROC_CHECK_ROOT`、`STATIC_USERMODEHELPER`。

### 7.2 第一阶段：按 V30 Pro 的 pselect 路线做分析

这个项目最初只做可行性判断，没有马上写 exploit。分析阶段做了几件很值钱的事：

1. **找到荣耀官方开源包**：4.14.186 内核源码，确认 `remove_waiter()` 和上游一字不差，漏洞在。
2. **用同版本 clang（r383902）重编内核**：得到带 DWARF 的 `vmlinux`，用来回答“ThinLTO 有没有把关键函数内联掉”“结构体偏移是多少”。
3. **算 pselect 位移 = 14**：`core_sys_select` 的 `stack_fds` 在帧内 +0x50，waiter 在 `do_futex` 帧内 +0x100，两者差 0x70，即 14 个字。
4. **重写 res-encode 编码器**：原来的编码器只能给 in/out 两个位图的同一个字位同一个值，位移 14 下会得到一棵错的红黑树。改成 4 源方案：每个 fd 按（in 位，out 位）四种组合选四种源 fd——可读可写用 `/dev/null`，不可读不可写用空 pipe 读端，只可读用有数据的 pipe 读端，只可写用 pipe 写端。
5. **确认可行性边界**：位移 0–15 可行，16–17 勉强，18 以上不行。

这条路线完成了分析、编码器和偏移表，但最终上机跑通的不是它。原因很现实：4.14 没有 Dirty Pipe（5.8+），V30 Pro 那套读原语搬不过来；`VMAP_STACK` 让内核栈走 vmalloc，页回收的时序要重新调；res-encode 还有 fd 319 污染 `rb_parent_color` 最高位的小尾巴。项目在实际 root 阶段换了一条更直接的写原语路线。

### 7.3 第二阶段：stamp_ring 路线

实际跑通的路线可以概括为：

```
simpleperf 采样内核 IP → 算 KASLR slide
  → tl_atom_ring 泄漏内核 rtmutex 地址 L
  → stamp_ring 用 sched_setattr 触发 PI 链，做 8 字节写
  → 写 audit_enabled=0，压住 audit 洪水
  → 写 selinux_state.initialized=0，打开窗口
  → 故意触发 oops，从 dmesg 的 x19 取当前 task_struct
  → 写 TASK+0x830 = init_cred（graft）
  → icfix：零写 init_cred+4，恢复 uid
  → fork 出 uid 0 子进程，起 root_daemon
```

关键细节：

- **写原语**：主写 `*(P+8) = rb_right`，侧写 `*(rb_right) = P`。`rb_right=0` 是干净零写；非 0 时必须是有效可映射的内核可写地址，否则侧写会 fault。
- **KASLR**：`simpleperf record -e cpu-clock:k` 采样内核 IP，和本地 `vmlinux` 的符号表比对，`slide = min(ip - 静态基址) & ~0x1fffff`。KASLR 每次开机都变，范围很大，必须每次重算。
- **窗口**：写 `selinux_state.initialized=0` 后，SELinux 走 allow-all，`dmesg` 可读。默认窗口约 20–30 秒，之后 adb 会退化；先写 `audit_enabled=0` 可以显著延长（实测窗口关掉后 framework 还能活 40 分钟以上），但 `initialized=0` 本身最终仍会拖死 framework。
- **取 task**：触发一个“干净的 oops”（例如往只读 `.text` 写），从 `dmesg` 的寄存器 dump 里读 `x19`。`x19` 是 `rt_mutex_adjust_prio_chain` 里的 task。校验条件用实测样本：`x26 == x19 + 0x1904`。注意不是反汇编里 `add x26,x19,#0x904` 的 0x904；早期脚本按 0x904 校验，成功样本全部被判失败。
- **graft**：`P = TASK + 0x828`，`rb_right = init_cred`，主写落到 `TASK + 0x830 = init_cred`。侧写会污染 `init_cred.usage` 和 `init_cred.uid`，所以马上用 `P = init_cred - 4`、`rb_right = 0` 做 icfix，把 `init_cred + 4`（uid）写回 0。icfix 要用预建好的 L，现场新建要 3 秒，来不及。
- **noexec**：graft 之后如果 exec `root_go.sh` 去 loadpol，20–30 秒内必 panic。所以当前方案不 exec，只保留 `root_daemon` 的 root 命令通道。设备侧通过 `/data/local/tmp/w8/root_cmd` 下发命令，`root_out` 收结果。

### 7.4 为什么 framework 会死

`initialized=0` 窗口的实际含义是“策略没加载”，不能当成 permissive 用。zygote fork 应用时会调用 `selinux_android_setcontext`，SID 转上下文失败，JNI 抛 FatalError，zygote abort，system_server 和所有 app 跟着死。加上 audit 洪水（`audit_lost` 千万级），init 线程组收到致命信号，最终 `Attempted to kill init`。

X30 Max 试过用 `loadpol` 在窗口内重新载入一份只把 kernel 域设为 permissive 的策略。`security_load_policy` 的 `!initialized` 分支本身能走通：run5 的 trace 里明确有 `rc=0 wrote=1112162/1112162 OK`。之前“loadpol 挂死”是更早一次运行的误判；真正的问题是窗口开得太久（54 秒，其中 34 秒花在读 dmesg 取 task），audit 洪泛把 system_server 和 init 拖死，以及 graft 后 exec 进入 loadpol 的链路在 20–30 秒内 panic。改用 noexec、只保留 daemon 通道后系统稳定。另一个问题是窗口内创建的文件没有合法 SELinux label，enforcing 恢复后连 `stat`、`chmod`、`unlink` 都被拒。

结论：X30 Max 最终接受“无头服务器”形态。root daemon 提供 uid 0 + kernel 域 + 全 caps，easytier + Debian chroot + sshd 正常工作，但 UI 和 app 不可用。要兼顾 UI，只能走 permissive_map 路线，把 initialized 保持为 1。

### 7.5 关键地址

以下是 X30 Max 5.0.0.219 的具体值，只适用于这个固件。

| 符号/变量 | 链接地址 |
|---|---|
| `selinux_state.initialized`（窗口目标） | `0xffffff800aca43a8`（P 指向 -8） |
| `audit_enabled` | `0xffffff800ac86ba0` |
| `init_cred` | `0xffffff800a969dd8` |
| `dmesg_restrict` | `0xffffff800ab7faa0` |
| `hung_task_panic` | `0xffffff800a9121b4` |
| `perf_event_paranoid`（oracle） | `0xffffff800a9126c8` |
| `task_struct.cred` | `+0x830`（写 `+0x828`） |
| `task_struct.pi_lock` | `+0x904` |

结构体：`cred.uid` 在 `+0x04`，`cap_*` 在 `+0x28..+0x50`；`task_struct.real_cred` 在 `+0x828`，`cred` 在 `+0x830`。

### 7.6 自动化与运维

host 侧用 systemd user service 跑 `auto_root.sh`：

- 用 `btime` 判断是不是新 boot（uptime 会因 adb 瞬断跳变，不可靠）。
- 新 boot 且未 root：清残留、预置 noexec 开关、跑解锁脚本。
- 解锁成功后，通过 root 命令通道拉起 easytier + chroot sshd。
- 每 30 秒监控 daemon 存活和自解锁时长。

设备侧 `root_daemon` 轮询 `root_cmd`，执行命令，写 `root_out`；每 15 秒对 `/dev/RT_Monitor` 做一次 ioctl，喂 AEE 的 hang_detect，防止看门狗复位。

真实重启不能靠 `adb reboot`（在坏 SELinux 状态下是空操作），也不能靠 `setprop sys.powerctl reboot`，只能通过 root 通道执行 `sync; /system/bin/reboot`。

### 7.7 结果与遗留

**状态：WIP。** 能稳定跑 uid 0 的 root daemon，但还不算完整 root：SELinux 仍是 Enforcing，framework 会死，开机依赖 host。

- 开机自动 root 打通：重启后约 2 分钟自动解锁，root daemon 常驻，easytier + chroot sshd 自动拉起。
- 自解锁稳定 1 小时以上（最终记录 3932 秒）。
- framework 死亡，设备是无头服务器；`getenforce` 仍显示 Enforcing；root 能力限定在 daemon。
- 开机自动化依赖 host 的 adb 隧道；host 关机或隧道断，设备重启后不会自动 root。

---

## 8. 案例三：Redmi 13C 5G（mt6835 / 5.15.194）

### 8.1 机型纠正

项目里旧称 `redmi-5c`，但设备实际是 **Redmi 13C 5G**：型号 `23124RN87C`，device/board `air`，SoC mt6835（Dimensity 6100+），Android 15。技术标识以 `23124RN87C` / `air` / `mt6835` 为准；旧名的来源没有最终确认，文档按实际机型写。

### 8.2 设备与约束

- Android 15 / SDK 35，初始内核 5.15.167，后来系统自动更新到 5.15.194（2026-08 补丁）。
- `boot.img` 从小米边缘 CDN 按 Range 拉当前版本，细节见 2.2。
- Bootloader 锁定，`ro.boot.flash.locked=1`，`verifiedbootstate=green`。
- `KALLSYMS=y / _ALL=y / _BASE_RELATIVE=y`，`DEBUG_INFO_BTF=y`，符号和结构偏移可以从 `boot.img` 离线恢复。
- `LTO_CLANG_FULL=y`、`CFI_CLANG=y + CFI_CLANG_SHADOW=y`、`CFI_PERMISSIVE` 未开，CFI 是强制态。
- `VMAP_STACK=y`，`RANDOMIZE_KSTACK_OFFSET_DEFAULT` 未开，`SLUB` + `SLAB_FREELIST_RANDOM`，`USER_NS` 未开。
- 硬约束：不触发系统更新；OTA 只能下载核验，不能安装/重启；root 必须 RAM-only；仓库私有，不公开序列号/域名/IP。

### 8.3 路线：LSPrivilege + tcp_zerocopy

Redmi 用 LSPrivilege 的 GhostLock backend，三条候选路线：

1. `select_stack`：pselect 位移算出来是 -2，不可用。
2. `multicast_waiter`：264 字节缓冲区，实测差 8 字节够不到 waiter。
3. `tcp_zerocopy`：最终选择。

tcp_zerocopy 的几何（5.15.194，kprobe + 反汇编对齐）：

| 量 | 值 |
|---|---|
| `__arm64_sys_futex` 入口 sp | S |
| `tcp_zerocopy_receive` 入口 sp | S - 0x280 |
| zc 局部变量地址 | do_tcp_sp + 0x40 = S - 0x240 |
| futex waiter（ghost）基址 | S - 0x2f8 |
| waiter->lock（+0x38） | S - 0x2c0 |

静态看，zc 的 copy 落点比 waiter 浅 0xb8，根本碰不到。但 `tcp_zerocopy_receive` 的 prologue 会保存寄存器块，范围是 `[do_tcp_sp - 0x60, do_tcp_sp - 0x08]`，正好落在 `waiter + 0x18 .. waiter + 0x77`。其中保存的 `x26` 在 zc 分支里被清零，正好落在 `waiter->lock` 上。这就解释了为什么在 zc 之后让 victim 再进内核，lock 会被清 0，然后 panic。

真正让写成功的是另一个现象：成功路径的 panic dump 里，`x27 = fake_lock`，说明那一次 zc copy 确实落到了 ghost 上。也就是说，`do_tcp_getsockopt` 的帧在某些条件下比静态值深 0xb0。这个“0xb0 位移”的触发条件到现在还没完全定位，但它是 Redmi 成功写的前提。

### 8.4 Loophole B 和写原语

Redmi 的写原语同样是 `rt_mutex_adjust_prio_chain` 的 boost 分支 `rb_erase(fake_w0)`。难点是写完之后 `rt_mutex_setprio` 会拿到一个非法的 `pi_task`，导致崩溃。

Loophole B 是独立复核时找到的第三条路：预先在 `fake_task->pi_waiters` 里放两棵树节点：

- `fake_root2`，优先级 100；
- `fake_w2`，作为 `rb_leftmost`，`task = 0`。

当被释放的 waiter（优先级 120）重新入队时，它比 100 大，走右子树，`rb_leftmost` 不动，仍然指向 `fake_w2`。于是 `pi_task = fake_w2->task = 0`。`rt_mutex_setprio` 的早退条件是 `pi_top_task == pi_task && effective_prio == prio`，`pi_top_task = 0`、`pi_task = 0`、优先级相等，于是直接返回，不再碰 runqueue。

这条路径让写原语和合法的 `pi_task` 不再互斥。

### 8.5 W1 / W2 与稳定性

W1 是关 SELinux，W2 是改 cred。Redmi 的 W1 一开始用 8 字节零写，结果把 `selinux_state.initialized`（偏移 +2）也清 0，SELinux 断裂，binder 事务报 -22，`hang_detect` 倒计时，约 6 分钟后重启。

修法是改成 leaf=0 的值写：写入 `page_base + 0x100`。这个值的字节 0 是 0，enforcing = 0；字节 2 来自 `page_base` 的 bits[16:23]，必须为奇数，initialized 才能保持 1。页对齐后 `page_base + 0x100` 的低 16 位固定是 `0x0100`，所以字节 2 只由页地址决定，不能假设任意页都行。实现里用 `payload_write_layout_accepts_page` 检查 `((page_base >> 16) & 1) == 1`，不满足就重新喷一页；总在同一个页上写，约一半概率会把 initialized 清 0。这个改动让 1 小时稳定性判据通过。

还有一个关键顺序：W2 把 `child->cred` 换成 `init_cred` 后，child 的 SELinux 域也变成 kernel。如果此时还在 enforcing，child 的每个 syscall 都会 EACCES（uid 0 + 全 caps 只绕 DAC，绕不过 MAC）。修法是在 cred 写落地后、verify 之前，先跑一次 W1（early），把 enforcing 打掉。

### 8.6 稳定性工程

Redmi 的 panic 主要有几类：

| 崩溃点 | 含义 |
|---|---|
| `rt_mutex_adjust_prio_chain + 0x4b8` | reclaim miss，回收页不是我们的 |
| `+0x1b0`（x27=0） | victim 的栈 waiter 在 zc 写之后被并发覆盖 |
| `+0x14b0` / `+0x1384` | `BUG_ON(top_waiter->lock != lock)`，waiter 字段被并发清掉 |
| `rt_mutex_setprio + 0x50` | `pi_task` 非法 |

降低 panic 的工程手段：

1. **settle 门**：开机后 fork 风暴期 `/proc/stat` 的进程创建率能到 60–190/s。exploit 释放 31 个 mm_struct 对象后、关闭最后一个 memfd 前，任何 fork 只要拿到本 slab 的空位，slab 就不会清空，leak 页不会被 discard，回收 send 拿不到该页。所以先等进程创建率降到 3000/s 以下再跑（阈值看起来很宽，但实测有效），最多等 3 分钟。
2. **32 KiB send**：64 KiB 的 unix send 线性头是 0xe80，会进 kmalloc-4k；如果 cache 空，新开 order-3 slab 会把刚 discard 的 leak 页抢走。改成 32 KiB，线性头为 0，`__alloc_skb(0)` 只分配 384 字节，进 kmalloc-512。
3. **不要 park**：顾问建议在 zc 写后让 victim `pause()` park，等 consumer 再触发 walk。实测三个 park 变体全部确定性 panic：victim 任何内核入口（包括触发 walk 的 syscall 本身或 park 的 schedule 链）都会覆盖 ghost。唯一安全形态是 victim 用户态空转，consumer 另线程触发。
4. **keeper + 重试**：残余 panic 概率无法严格归零，因为 uid 2000 无法阻止系统 fork 分配 mm_struct，也没有内核读原语在触发前验证 fake 页/waiter。生产配置靠 keeper 的门 + 重试 + 稳定判据兜住用户体验。

实测结果：

- 1 小时稳定性判据 PASS：60 分钟、0 重启、60/60 采样 uid 0 + Permissive，chroot/dropbear/easytier/ssh 全程在线。
- 10 轮 `adb reboot`：10/10 root 成功，1 次额外重启（keeper 的第二次 attempt 自动恢复，恢复时间 139 秒）。
- 残余 panic 概率约 8%，主要在 reclaim miss 和 victim 栈 waiter 竞争两类。

### 8.7 host 侧

Redmi 的 host 侧模式：

- `redmi-sh.sh`：adb / REPL 封装。`sh_shell` 走 uid 2000，`repl` 走 `/data/local/tmp/.lsprivilege_repl` 的 UNIX socket，每连接 fork 一个 `sh -i`。
- `redmi-root.sh`：幂等重新 root。已 root 直接返回；否则跑 lp5，轮询 REPL 的 `id -u == 0`；失败等设备回来重试，最多 5 轮。
- `redmi-chroot.sh`：推 rootfs / easytier / 配置，解包 `/data/debian`，挂 proc/sys/dev/pts/data/sdcard，起 dropbear 和 easytier。
- `redmi-auto.sh`：keeper，每 2 分钟一轮，关 OTA、检查 root、起 chroot。
- `redmi-watchdog.sh`：60 秒巡检，连续 3 分钟半挂才 `adb reboot`，避免开机瞬态误判。

设备侧 `redmi-chroot-up.sh` 是幂等的：rootfs 已解包就跳过；mount 每次都重挂；dropbear 和 easytier 用 `setsid nohup` 脱离 REPL 会话；`ip rule add pref 28000 lookup main` 补 Android 策略路由缺的 main 表。

### 8.8 结果与遗留

**状态：基本完成。** root 链、SELinux、1 小时稳定性都过了，但重打仍有约 8% 的 panic 概率，几个工程问题没有归零。

- 全血 root 达成，1 小时稳定判据 PASS。
- 残余 panic 概率未归零；成功路径的 0xb0 栈位移机制还没定位；没有内核读原语，无法在触发前验证 fake 页。
- gid 有侧写造成的垃圾值，属于 cosmetic，uid 不受影响。
- SELinux label 有残留，部分进程/文件标签非标准。
- easytier 会周期性抖动，进程在但组网断，keeper 只查进程存活，查不出这类故障。
- 生产配置保持 lp43（md5 `8d7ff6f9…`），lp45/lp46 的 close 窗口收窄机制成立但端到端无收益，未部署。

---

## 9. 三条路线的横向比较与选择建议

### 9.1 怎么选

- **华为麒麟 + hkip 全开**：参考 V30 Pro。重点是 hkip 位图、enforcing 指针受保护、模块加载的 vendor_file 标签。page-cred 比 graft init_cred 更稳，因为不改全局 cred。
- **老 MTK / 4.14 / 没有 Dirty Pipe**：参考 X30 Max。pselect 可能因 LTO/位移不可行；可以考虑 sched_setattr PI 写原语 + oops 取 task + graft。代价是 SELinux 难保持，framework 可能死。
- **现代 5.15 / 有 BTF / tcp zerocopy 可用**：参考 Redmi。先算三条 reclaim 路线的几何，选最接近的；W1 一定要保留 initialized；用 settle 门和 keeper 兜住残余 panic。
- **出货内核 `MODULE_SIG_FORCE=y`**：模块路线堵死，只能直接改写原语或 permissive_map 直改。
- **要当日常手机用**：不要走 initialized=0 窗口。必须走 permissive_map 或保 initialized 的叶写，保证 framework 活着。
- **只当服务器用**：initialized=0 窗口 + root daemon 可以接受，但要知道 UI / app 会死。

### 9.2 共同的成功条件

1. 洞在，且触发链没有被编译器完全内联掉。
2. 有一个可用的 carrier，能把伪造 waiter 覆盖到栈上。
3. 有一个稳定的 KASLR 泄漏或 physmap 别名。
4. 写原语的侧写可控。
5. SELinux 方案能让目标进程真正可用。
6. 有崩溃恢复和自动重试。

缺任何一条，都会停在“拿到 uid 0 但用不了”或者“每次跑都 panic”的半成品状态。

---

## 10. 从零推导：三次 session 的关键转折

这一节把三个项目从零开始的过程压缩成“决策链”。你为自己的设备重做时，可以照着这个顺序想。

### 10.1 V30 Pro：先把写语义钉死，再谈 root

最初的状态是“有一个 GhostLock 的 exploit 代码，但一直打不中”。真正的转折来自把 mode-5 的读写语义完全解码，地址本身反而次要：

- 栈上的 waiter 树字 = `(value, target)`，通过 pselect 的 `fd_set` 种进去；
- `rb_erase` 的 Case 3 做 `[target] ← value`，附带 `[value + 8]` 的侧写；
- 读原语是把地址写进 `random_table[boot_id].data`，再读 `/proc/sys/kernel/random/boot_id` 拿 16 字节；
- 页面侧的 `fake_parent` 决定走不走 erase 分支，`slot - 8` 是唯一验证过安全的邻域。

语义清楚之后，才可能做 page-cred：先让 victim `unshare(CLONE_NEWUSER)` 过 hkip 白名单，再在可控页里伪造完整 cred，最后把 `task->cred` 换过去。第一次落地是 2026-11-24 凌晨，之后又解决了 canonical `user_ns`（否则 `cap_capable` 比指针失败）、K1 域转换、shell REPL、SELinux permissive。

几个反直觉的结论：

- **`getenforce` 不可信**，必须用行为探针。
- **不能手动踢 `selinux_state + 8`**，三次深砖。
- **hkip 的 BUG 不在 TEE**，在 `prepare_creds` 的 gid 位图。
- **`adb tcpip` 必须在落地前**，否则杀掉整棵树。
- **第一次跑最容易成功**，fresh boot 的 SLUB 基线最干净。

推导过程的关键节点：

| 阶段 | 当时的问题 | 验证手段 | 得到的结论 |
|---|---|---|---|
| 1 | 现成 exploit 一直打不中 | 打开 crumb 日志、对比 kick 耗时 | 先把 mode-5 的读写语义钉死，不急着换代码 |
| 2 | 写原语能写，但落地率低 | kick oracle（0ms 落地 / 149ms miss）+ slab gate | 落空多数是回收页不是我们的，换 session 比重试更好 |
| 3 | 拿到 uid 0 但 caps 不生效 | `cap_capable` 反汇编 | `user_ns` 必须用 canonical 地址，physmap 别名会让指针比较失败 |
| 4 | root 后手机自己重启 | pstore 的 call trace | 真凶是 hkip 的 gid 位图 BUG，TEE 失联是表象 |
| 5 | enforcing 指针受 hypervisor 保护 | 反汇编 `security_compute_av` / `selinux_policy_commit` | 不能直接踢；只能复制策略改 permissive_map |
| 6 | 模块加载 EPERM | finit errno oracle | 文件标签是钥匙，用 `vendor_file` 标签的 loop 挂载 |
| 7 | 长时间稳定 | keeper / watchdog / pstore | adb tcpip、fscrypt、早期 DFX 重启是主要运维坑 |

### 10.2 X30 Max：计划走 pselect，实际走了另一条路

这个项目最值得学习的是“及时换路”。

第一阶段按 V30 Pro 的经验做：找开源包、重编内核、算 pselect 位移 14、重写 res-encode。分析结论是“可行”，但上机前发现几个硬问题：4.14 没有 Dirty Pipe，V30 的读原语搬不过来；`VMAP_STACK` 让栈回收时序不同；res-encode 还有 fd 319 的尾巴。

第二阶段换成更直接的路线：

1. 用 simpleperf 采样内核 IP，算 slide；
2. 用 sched_setattr 的 PI 链做 8 字节写；
3. 写 `audit_enabled=0`，压 audit；
4. 写 `selinux_state.initialized=0`，开窗口；
5. 故意 oops，从 `x19` 取 task；
6. graft `init_cred`，icfix，fork daemon。

每一步都有坑：oops 会触发 WDT 复位，要靠 `/proc/wdk` 关看门狗；窗口内创建的文件没有合法 label；graft 后 exec 进入 loadpol 的链路会 panic；framework 必死。最后接受“无头服务器”形态，把 root 做成 daemon 通道。

这里的经验是：**分析阶段的“可行”不等于上机可行**。当一条路线的依赖（Dirty Pipe、perf task 泄漏、模块签名）不成立时，换一条更原始的写原语，可能比硬修更快。

推导过程的关键节点：

| 阶段 | 当时的问题 | 验证手段 | 得到的结论 |
|---|---|---|---|
| 1 | 公开资料说“软件路全灭” | 找荣耀官方开源包 | 4.14.186 源码里 `remove_waiter()` 仍用 `current`，洞在 |
| 2 | 不知道编译器有没有把函数内联掉 | 用 r383902 重编内核 | 触发链函数还在，pselect 位移 = 14 |
| 3 | 位移 14 超出旧编码器能力 | 重写 res-encode 为 4 源 | 0–15 可行，16–17 勉强，18+ 不行 |
| 4 | 4.14 没有 Dirty Pipe，perf task 泄漏也被挡 | 换写原语 | 改用 sched_setattr PI 链 + oops 取 task |
| 5 | oops 后设备约 6–26 秒复位 | 对照 pstore / boot reason | MTK 看门狗；用 `/proc/wdk` 关掉 |
| 6 | 拿到 task 但 graft 后 20–30 秒 panic | 分离 noexec 实验 | 不 exec loadpol，只保留 root daemon |
| 7 | SELinux 放行代价 | 观察 framework / zygote | initialized=0 必杀 framework，接受无头服务器 |

### 10.3 Redmi：把概率问题变成工程问题

Redmi 的难点在“写了之后怎么不崩”，“能不能写”已经解决了。

一开始三条 reclaim 路线静态几何都不重叠：tcp 差 0xb8，select 差 0xe8，multicast 差 8 字节。按静态分析应该全部不可行。但历史上确实写成功过 `selinux_enforcing=0`，于是团队去查“0xb0 未建模帧”。

过程中有几个关键发现：

- **RB 颜色约定**：`RB_BLACK=1`、`RB_RED=0`，和直觉相反。颜色搞反会直接 `rb_insert_color` 崩溃。
- **Loophole B**：预先放一棵 fake 树，让 `pi_task=0`，绕过 `rt_mutex_setprio` 的崩溃。
- **W1 的 initialized 副作用**：8 字节零写会把 `initialized` 清 0，framework 约 6 分钟必死。改成 leaf=0 的值写，保 initialized。
- **settle 门**：开机 fork 风暴会抢走 leak slab，等进程创建率降下来再跑。
- **32 KiB send**：避免 kmalloc-4k 线性头抢页。

最后的结果是：1 小时稳定 PASS，10/10 root 成功，残余约 8% panic 靠 keeper 重试兜住。0xb0 的触发条件仍未完全定位，但没有它也能把系统做到可用。

这里的经验是：**当概率无法归零时，把它变成工程问题**——加门、加重试、加监控，把用户感知从“经常崩”降到“偶尔重启一次，几分钟恢复”。

推导过程的关键节点：

| 阶段 | 当时的问题 | 验证手段 | 得到的结论 |
|---|---|---|---|
| 1 | 新机型，什么都不知道 | 只读指纹 + boot.img 离线解析 | mt6835 / 5.15.194，有内嵌 kallsyms 和 BTF |
| 2 | 三条 reclaim 路线选哪条 | 反汇编 + kprobe 量栈帧 | pselect 位移 -2、multicast 差 8B，只能试 tcp zc |
| 3 | 静态几何差 0xb8，按理够不到 | 对比 panic dump 的 x27 | 成功路径确实有 0xb0 的未建模帧 |
| 4 | `rb_insert_color` 崩溃 | 反汇编红黑树 | RB_BLACK=1、RB_RED=0，颜色约定反了 |
| 5 | 写后 `rt_mutex_setprio` 崩 | 全函数反汇编 | Loophole B：fake 树让 `pi_task=0` 早退 |
| 6 | root 后约 6 分钟 hang | BTF + `selinux_state` 布局 | W1 零写清掉了 initialized；改 leaf=0 值写 |
| 7 | 残余约 8% panic | kprobe / perf tracepoint | reclaim miss 与 victim 栈 waiter 竞争；加 settle 门 + keeper 重试 |

---

## 11. 风险、红线与运维

### 11.1 绝对不要做的事

- 不要 `remount,rw` 系统分区，不要刷 `vbmeta`，不要关 verity。BL 锁 + 只读分区 + dm-verity 三层叠加，写坏就是深砖。
- 不要手动改 `selinux_state + 8` 的 enforcing 指针。V30 Pro 上三次深砖。
- 不要覆盖 `/data/misc/adb/adb_keys`，只能追加。覆盖会把 host 锁在 USB 外。
- 不要用 `pkill -f`，容易自匹配。用精确 `pgrep` + `kill`。
- 不要在 host 通过 WiFi adb 观察时开飞行模式，会把自己踢下线。
- 不要在 root 起来后做 `adb tcpip`，会杀掉 adbd 派生的整棵树。
- 不要公开序列号、IP、域名、SSH 私钥、easytier `network_secret`。

### 11.2 崩溃恢复

- 半挂（adb 在，shell exec 失败）：`adb reboot`。
- 深砖（`adb reboot` 也卡死）：物理长按电源键。
- 掉线超过 20 分钟：停止重试，检查 USB / 电源 / 设备状态。
- panic 现场：pstore / `console-ramoops`，很多设备不需要 root 就能读。
- 崩溃预算：连续失败 N 次就停，防止 bootloop。X30 Max 的 APK 用 5 次熔断；Redmi 的 keeper 用 5 轮重试。

### 11.3 OTA

RAM-only root 的前提是漏洞不被补。设备自动更新可能把 GhostLock 修掉。只改 `/data` 的关 OTA 手段：

```sh
settings put global ota_disable_automatic_update 1
pm uninstall --user 0 com.android.updater
```

第二条是 MIUI 的主更新 App，卸载后无法检查/下载/触发 OTA；`pm install-existing` 可以恢复。两条都跨重启持久，幂等。keeper 可以每轮重申。

### 11.4 隐私

公开发布前，至少替换：

- 设备序列号 → `<serial>`
- 内网 IP → `<phone-ip>` / `<host-ip>`
- 域名 → `<domain>`
- SSH 公钥/私钥、adb key → 删除或替换
- easytier 网络名、`network_secret`、relay 地址 → 删除
- 应用包名如果包含用户名 → 改成 `com.example.rootapp`

---

## 12. 附件清单

附件都在仓库的 `files/` 目录。

| 文件 | 作用 |
|---|---|
| [`01-fingerprint.sh`](files/01-fingerprint.sh) | 只读指纹采集：内核、配置、SELinux、ashmem、perf、kallsyms、块设备 |
| [`02-pselect_shift.py`](files/02-pselect_shift.py) | 从 `vmlinux` 反汇编算 pselect 位移 |
| [`03-img_offsets.py`](files/03-img_offsets.py) | 从 `System.map` + 重定位表提取符号相对偏移和 `random_table` 条目 |
| [`04-permissive_map.c`](files/04-permissive_map.c) | V30 Pro 的 v30fix2 模块核心：hkip 位图 + permissive_map + 清 AVC |
| [`05-root_daemon.c`](files/05-root_daemon.c) | uid 0 命令通道 daemon：root_cmd / root_out / 授权策略 |
| [`06-su_client.c`](files/06-su_client.c) | su 客户端：通过抽象 socket 把命令交给 daemon |
| [`07-keeper.sh`](files/07-keeper.sh) | host 侧 keeper 模板：巡检、重打、拉起服务、OTA 关闭 |
| [`08-on-device-services.sh`](files/08-on-device-services.sh) | 设备侧幂等脚本：chroot + dropbear + easytier + 路由规则 |
| [`09-CHECKLIST.md`](files/09-CHECKLIST.md) | 移植检查清单，可打印 |

**没有放进去的东西**：完整的 exploit `main.c`（5000 多行、强设备相关）、各机型的 `vmlinux` / `boot.img`、签名密钥、easytier 配置、设备序列号。这些要么太大，要么涉及隐私，要么换设备就必须重做。本文和附件给你的是方法和可复用的外围工具，核心 exploit 需要按你的设备重新推导。

---

## 附录 A：术语表

| 术语 | 解释 |
|---|---|
| waiter | 内核栈上的等待者结构，线程等锁时使用 |
| carrier | 用来覆盖 waiter 栈内存的系统调用，如 pselect、getsockopt |
| reclaim | 让 carrier 的栈缓冲区落到 waiter 原来位置的过程 |
| page-cred | 在可控页里伪造完整 cred，再换 `task->cred` 指针 |
| graft | 直接把 `task->cred` 写成 `init_cred` |
| icfix | graft 后修复被侧写污染的 `init_cred` |
| physmap / direct map | 内核把物理内存线性映射到的虚拟地址区 |
| slide | KASLR 的运行时偏移 |
| permissive_map | SELinux 策略里按域标记 permissive 的位图 |
| initialized | `selinux_state` 里表示策略是否已加载的字节 |
| res-encode | 用 fd 就绪状态编码 pselect 结果位图的值 |
| settle 门 | 等系统 fork 风暴平息再跑 exploit 的门禁 |
| keeper | host 侧常驻脚本，负责检测和恢复 root |

## 附录 B：常见错误对照

| 现象 | 可能原因 | 处理 |
|---|---|---|
| `finit_module` errno=1 | 文件标签不对，或 enforcing 还在 | 用 `vendor_file` 标签 loop 挂载；确认模块加载权限 |
| `finit_module` errno=129 | `sig_enforce=1` | 先 mode-10 零写 `sig_enforce` |
| `finit_module` errno=17 | 同名模块已加载 | 视为成功 |
| `getenforce` 永远是 Enforcing | 内核把它编译成常量 | 用 `mount` / `mknod` / `tun` / `chcon` 行为探针 |
| root 后约 6 分钟重启 | W1 清掉了 `initialized` | 改成保 initialized 的叶写 |
| root 后约 13–27 分钟干净重启 | 早期观察到的华为 DFX 重启（`dfx_pm_system_reset`） | 先查 pstore；再确认 HKIP uid/gid 位图是否漏填，两者不要混为一谈 |
| 落地后 victim 消失 | adb 会话关闭 / `adb tcpip` 杀树 | 用 `setsid` 脱会话；tcpip 放落地前 |
| `ENOKEY` / errno 126 | fscrypt 加密目录没有 key | 用普通目录；或先让 shell 用户预读文件进 page cache |
| reclaim 一直 miss | 系统 fork 抢走 mm_struct slab | 加 settle 门；检查 send 大小和线性头 |
| `BUG_ON(top_waiter->lock != lock)` | waiter 字段被并发清掉 | 检查 carrier 时序；加 inflight 保护 |
| panic 在 `rt_mutex_setprio` | `pi_task` 非法 | 用 Loophole B 让 `pi_task=0` |

## 附录 C：一句话总结

GhostLock 给了一个“8 字节写 + 零写”的原语；真正决定成败的，是你能不能找到一条稳定的 carrier 把伪造 waiter 送到栈上，能不能把 side write 控制住，以及拿到 uid 0 之后能不能让 SELinux 和目标进程活着。三台设备分别用 pselect、sched_setattr、tcp zerocopy 回答了前两个问题，用模块 permissive_map、initialized 窗口、保 initialized 叶写回答了第三个问题。

---

*本文基于三台自有设备的真实实验记录整理。请只在你拥有或获授权的设备上复现。*
