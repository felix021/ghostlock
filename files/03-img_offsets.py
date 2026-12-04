#!/usr/bin/env python3
"""03-img_offsets.py — 从 System.map + 重定位表提取 exploit 需要的符号偏移。

用法：
  python3 -I 03-img_offsets.py <System.map> <readelf -rW 输出> <输出文件> <vmlinux>

输入：
  System.map          自编内核或从镜像恢复的符号表
  readelf -rW 输出    aarch64-linux-gnu-readelf -rW vmlinux > rela.txt
  vmlinux             带符号的 ELF，用来读字符串和 cross-check

输出：
  相对 _text 的符号偏移、CFI 跳板、random_table 条目。
  这些偏移只对当前镜像有效；出货镜像和自编镜像的链接布局可能不同。
"""
import bisect
import os
import subprocess
import sys

if len(sys.argv) != 5:
    sys.exit(__doc__)

map_path, rela_path, out_path, VMLINUX = sys.argv[1:5]
OBJDUMP = os.environ.get("OBJDUMP", "aarch64-linux-gnu-objdump")

syms = []
for l in open(map_path):
    a, t, n = l.split()
    syms.append((int(a, 16), n))
syms.sort()
addrs = [a for a, _ in syms]


def name(a):
    i = bisect.bisect_right(addrs, a) - 1
    sa, sn = syms[i]
    return sn if sa == a else f"{sn}+{a - sa:#x}"


byname = {}
for a, n in syms:
    byname.setdefault(n, a)
TEXT = byname["_text"]
out = []

want_exact = [
    "_text", "_stext", "_etext", "init_task", "init_cred", "init_uts_ns",
    "empty_zero_page", "init_user_ns", "root_user", "init_groups",
    "root_task_group", "selinux_state", "selinux_enabled", "kptr_restrict",
    "security_hook_heads", "selinux_hooks", "selinux_blob_sizes",
    "kmalloc_caches", "anon_pipe_buf_ops", "ashmem_misc", "ashmem_fops",
    "ashmem_ioctl", "ashmem_compat_ioctl", "ashmem_mmap", "ashmem_open",
    "ashmem_release", "copy_splice_read", "noop_llseek", "nfulnl_logger",
    "random_table", "boot_id", "system_unbound_wq",
    "call_usermodehelper_exec_work", "modprobe_path", "core_pattern",
    "sys_call_table", "init_nsproxy", "init_fs", "init_files", "init_mm",
    "init_net", "init_pid_ns", "init_cgroup_ns", "commit_creds",
    "prepare_kernel_cred", "kallsyms_lookup_name", "proc_do_uuid",
    "proc_dostring", "do_futex", "futex_requeue", "sys_futex",
    "sys_pselect6", "sys_select", "core_sys_select", "do_select",
    "rt_mutex_adjust_prio_chain", "rt_mutex_adjust_pi", "rt_mutex_setprio",
    "sys_sched_setattr", "rt_mutex_start_proxy_lock", "futex_wait",
    "futex_wait_setup", "futex_lock_pi", "cgroup_mutex", "reboot_mode",
    "kimage_vaddr", "kimage_voffset", "memstart_addr", "__per_cpu_offset",
    "configfs_rename_sem", "init_thread_union", "__init_begin", "__init_end",
    "_sdata", "_edata", "__start_rodata", "__end_rodata", "__cfi_check",
    "__ubsan_handle_cfi_check_fail",
]

out.append("# 自编版镜像偏移（相对 _text）。出货镜像的链接布局可能不同，只能当参考。")
out.append(f"_text = {TEXT:#x}")
for n in want_exact:
    a = byname.get(n)
    out.append(f"{n:48s} {'-' if a is None else f'{a:#x}  off {a - TEXT:#x}'}")

out.append("")
out.append("# 带后缀的符号（ThinLTO 改名 / CFI 跳板）")
for a, n in syms:
    base = n.split("$")[0].split(".llvm.")[0].split(".cfi_jt")[0]
    if base in (
        "configfs_read_file", "configfs_write_file", "configfs_read_bin_file",
        "configfs_write_bin_file", "ashmem_open", "ashmem_release",
        "ashmem_ioctl", "ashmem_mmap", "noop_llseek",
        "call_usermodehelper_exec_work", "nfulnl_log", "nfulnl_rcv",
        "commit_creds", "remove_waiter", "rt_mutex_adjust_prio_chain",
        "rt_mutex_start_proxy_lock", "__sched_setscheduler", "proc_do_uuid",
        "sched_setattr",
    ):
        out.append(f"{n:70s} {a:#x}  off {a - TEXT:#x}")

out.append("")
out.append("# random_table 条目")
out.append("# 4.14 的 struct ctl_table 步长 0x40：")
out.append("# procname@0 data@8 maxlen@0x10 mode@0x14 child@0x18 "
           "proc_handler@0x20 extra1@0x28 extra2@0x30")
out.append("# 换内核时先用 pahole/BTF 确认步长和字段偏移。")

rela = {}
for l in open(rela_path):
    p = l.split()
    if len(p) == 4 and p[2] == "R_AARCH64_RELATIVE":
        rela[int(p[0], 16)] = int(p[-1], 16) & (2**64 - 1)

rt = byname["random_table"]
i = 0
while True:
    e = rt + i * 0x40
    if e in rela or (e + 8) in rela:
        pn = rela.get(e)
        data = rela.get(e + 8)
        h = rela.get(e + 0x20)
        f_ = lambda v: name(v) if v else "-"

        def cstr(a):
            r = subprocess.run(
                [OBJDUMP, "-s",
                 f"--start-address={a:#x}", f"--stop-address={a + 40:#x}", VMLINUX],
                capture_output=True, text=True).stdout
            bs = b""
            for l in r.splitlines():
                q = l.split()
                if len(q) >= 3 and q[0].startswith("ffffff") and all(
                        len(x) == 8 and all(c in "0123456789abcdef" for c in x)
                        for x in q[1:-1]):
                    for w in q[1:-1]:
                        bs += bytes.fromhex(w)
            return bs.split(b"\0")[0].decode("latin1")

        out.append(
            f"[{i:2d}] +{e - TEXT:#x} procname={cstr(pn) if pn else '-'!r} "
            f"data={f_(data)} handler={f_(h)}")
        i += 1
    else:
        break

out.append("")
nl = byname["nfulnl_logger"]
out.append(f"nfulnl_logger+0 (name ptr) -> {name(rela.get(nl, 0))}")

open(out_path, "w").write("\n".join(out) + "\n")
print("\n".join(out))
