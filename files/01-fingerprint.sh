#!/bin/sh
# 01-fingerprint.sh — 只读采集一台 Android 设备的 root 可行性指纹。
#
# 用法：
#   SERIAL=<adb序列号> sh 01-fingerprint.sh > device-fingerprint.txt
#
# 说明：
#   - 全部是读操作；只有 /dev/ashmem* 的打开探测会在内核里建一个临时对象，
#     不落盘，但会在内核日志里留一条 SELinux 拒绝记录。
#   - 输出里有序列号、型号等设备标识。只做本地分析，不要公开。
#   - 用户版系统上很多文件读不到，脚本会把报错原样写进输出。
#     空段落不代表“没有这个东西”，只代表“当前权限看不到”。
set -u

SERIAL="${SERIAL:-}"
ADB="${ADB:-adb}"

if [ -z "$SERIAL" ]; then
  echo "用法：SERIAL=<adb序列号> sh $0 > device-fingerprint.txt" >&2
  exit 2
fi

if ! $ADB -s "$SERIAL" get-state >/dev/null 2>&1; then
  echo "设备 $SERIAL 不在线，先运行：$ADB devices -l" >&2
  exit 3
fi

echo "adb devices -l:"
$ADB devices -l
echo

$ADB -s "$SERIAL" shell sh <<'REMOTE'
exec 2>&1
section() { echo; echo "===== $* ====="; }

section date
date

section id
id
cat /proc/self/attr/current 2>&1
grep -E "^(Uid|Gid|Groups|CapEff|CapBnd|Seccomp|NoNewPrivs)" /proc/self/status 2>&1
getenforce 2>&1

section uname
uname -a
cat /proc/version 2>&1
grep -E "Android|Release" /proc/version 2>&1

section getprop
for p in \
  ro.product.brand ro.product.manufacturer ro.product.model ro.product.device \
  ro.product.name ro.product.board ro.marketing.name ro.hardware ro.board.platform \
  ro.build.fingerprint ro.build.version.incremental ro.build.version.release \
  ro.build.version.sdk ro.build.version.security_patch ro.build.version.date \
  ro.build.type ro.build.tags ro.boot.verifiedbootstate ro.boot.flash.locked \
  ro.boot.vbmeta.device_state ro.boot.selinux ro.kernel.version \
  ro.kernel.security_patch ro.vendor.build.version.security_patch \
  ro.build.display.id ro.build.display.version ro.serialno ro.boot.serialno; do
  echo "$p=$(getprop $p 2>&1)"
done

section sysctl
for f in kptr_restrict dmesg_restrict perf_event_paranoid unprivileged_bpf_disabled \
         random/boot_id; do
  echo "/proc/sys/kernel/$f=$(cat /proc/sys/kernel/$f 2>&1)"
done
echo "--- dmesg 可读性："
dmesg 2>&1 | head -c 300
echo

section config_gz
if [ -e /proc/config.gz ]; then
  echo "config lines: $(gzip -dc /proc/config.gz 2>&1 | wc -l)"
  gzip -dc /proc/config.gz 2>&1 | grep -E "^(# )?CONFIG_(RANDOMIZE_BASE|RELOCATABLE|ARM64_VA_BITS|PREEMPT|FUTEX|FUTEX_PI|RT_MUTEXES|LTO|THINLTO|LTO_CLANG|CFI|CFI_CLANG|CFI_PERMISSIVE|KALLSYMS|KALLSYMS_ALL|KALLSYMS_BASE_RELATIVE|DEBUG_INFO|DEBUG_INFO_BTF|SLUB|SLAB_FREELIST_RANDOM|VMAP_STACK|RANDOMIZE_KSTACK_OFFSET|INIT_ON_ALLOC_DEFAULT_ON|SECURITY_SELINUX|SECURITY_SELINUX_DEVELOP|USER_NS|MODULES|MODVERSIONS|MODULE_SIG|MODULE_SIG_FORCE|SECCOMP|USERFAULTFD|KPROBES|FTRACE|CONFIGFS_FS|ASHMEM|HARDENED_USERCOPY|STRICT_KERNEL_RWX|STRICT_DEVMEM|KEXEC|DEBUG_CREDENTIALS|DEBUG_RT_MUTEXES)(=| is not set)"
else
  echo "/proc/config.gz 不存在或没权限：$(ls -laZ /proc/config.gz 2>&1)"
fi

section readability
for f in \
  /proc/config.gz /proc/kallsyms /proc/cmdline /proc/iomem /proc/partitions \
  /proc/slabinfo /proc/buddyinfo /proc/zoneinfo /proc/vmallocinfo /proc/modules \
  /proc/stat /sys/kernel/debug /config /sys/fs/selinux/enforce \
  /dev/ashmem /dev/binder /dev/hwbinder /dev/vndbinder /dev/kgsl /dev/dri \
  /dev/ion /dev/dma_heap /dev/block/by-name/boot /dev/block/by-name/vendor_boot \
  /dev/block/by-name/super /dev/block/by-name/dtbo /dev/block/by-name/vbmeta; do
  printf '%s: %s | head: ' "$f" "$(ls -ldZ "$f" 2>&1 | cut -c1-80)"
  if [ -d "$f" ] 2>/dev/null; then
    ls "$f" 2>&1 | head -3 | tr '\n' ' '
  else
    head -c 200 "$f" 2>&1 | tr '\n\r' '  '
  fi
  echo
done

section kallsyms
if [ -r /proc/kallsyms ]; then
  KS=$(cat /proc/kallsyms)
  echo "lines: $(echo "$KS" | wc -l)"
  echo "$KS" | head -3
  echo "cfi_jt 符号数：$(echo "$KS" | grep -c '\.cfi_jt')"
  echo "init_cred 数据符号条数：$(echo "$KS" | grep -c ' init_cred$')"
  echo "--- 触发链函数"
  echo "$KS" | grep -E ' [A-Za-z] (remove_waiter|rt_mutex_start_proxy_lock|rt_mutex_adjust_prio_chain|rt_mutex_adjust_pi|rt_mutex_setprio|sched_setattr|__arm64_sys_sched_setattr|__arm64_sys_futex|do_futex|futex_requeue|futex_wait_requeue_pi|futex_wait|futex_lock_pi|__arm64_sys_pselect6|core_sys_select|do_select|commit_creds|prepare_kernel_cred|configfs_read_file|configfs_write_file|ashmem_ioctl|proc_do_uuid)([.$][A-Za-z0-9_]+)?$'
  echo "--- 数据符号（预期查不到，查到了说明开了 KALLSYMS_ALL）"
  echo "$KS" | grep -E ' [A-Za-z] (selinux_state|selinux_enforcing|ashmem_fops|ashmem_misc|init_cred|init_task|init_user_ns|empty_zero_page|kmalloc_caches|anon_pipe_buf_ops|system_unbound_wq|init_pid_ns|init_nsproxy|security_hook_heads|boot_id|sysctl_bootid|random_table|modprobe_path|core_pattern|selinux_hooks|selinux_enabled|nfulnl_logger|init_uts_ns)([.$][A-Za-z0-9_]+)?$'
else
  echo "/proc/kallsyms 读不了：$(ls -laZ /proc/kallsyms 2>&1)"
fi

section dev_ashmem
ls -laZ /dev/ashmem* 2>&1
for n in /dev/ashmem*; do
  [ -e "$n" ] || continue
  if (exec 3<>"$n") 2>/dev/null; then
    echo "$n: O_RDWR open OK"
  else
    echo "$n: open FAILED"
  fi
done

section dev_binder
ls -laZ /dev/binder /dev/hwbinder /dev/vndbinder /dev/tee0 /dev/tc_ns 2>&1

section dev_gpu
ls -laZ /dev/kgsl /dev/dri /dev/kgsl-3d0 /dev/kgsl-3d1 /dev/ion /dev/dma_heap /dev/mali0 2>&1 | head -30

section block
cat /proc/partitions 2>&1 | head -60
ls -laZ /dev/block/by-name/ 2>&1 | head -80

section mounts
cat /proc/mounts 2>&1 | grep -E "configfs|tracefs|debugfs|selinuxfs|binderfs|pstore| /data | /system | /vendor | /product | / | boot" | head -50

section configfs
ls -laZ /config/ 2>&1 | head -30
ls -laZ /config/usb_gadget/ 2>&1 | head -10

section selinuxfs
cat /sys/fs/selinux/enforce 2>&1
cat /sys/fs/selinux/policyvers 2>&1
ls /sys/fs/selinux/ 2>&1 | tr '\n' ' '
echo

section devicetree
cat /proc/device-tree/model 2>&1 | tr '\0' ' '
echo
cat /proc/device-tree/compatible 2>&1 | tr '\0' ' '
echo
ls /proc/device-tree/chosen 2>&1 | tr '\n' ' '
echo

section mem
grep -E "MemTotal|MemFree|MemAvailable|SwapTotal" /proc/meminfo 2>&1
cat /proc/buddyinfo 2>&1 | head -12

section iomem
head -15 /proc/iomem 2>&1

section ota_leftovers
ls -la /data/ota_package /data/hw_init /data/update /cache/hw_init /data/local/tmp 2>&1 | head -40

section root_status
ls -laZ /data/adb/magisk /data/adb/modules /data/adb/service.d /data/local/tmp 2>&1 | head -40
ps -A 2>&1 | grep -iE "magisk|kernelsu" | head -20

section uptime
uptime 2>&1
REMOTE
