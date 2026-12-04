#!/system/bin/sh
# 08-on-device-services.sh — 设备侧幂等服务脚本：chroot + dropbear + easytier。
#
# 由 host 的 keeper 通过 root 通道执行，或在 root shell 里手动跑：
#   sh /data/local/tmp/08-on-device-services.sh
#
# 设计：
#   - rootfs 只解包一次，放在 /data 的普通目录（不要放在 fscrypt 加密目录）。
#   - mount 每次 boot 重挂，重启后不保留。
#   - dropbear / easytier 用 setsid nohup 脱离父会话，避免 root 通道关闭时被杀。
#   - Android 策略路由缺 main 表，easytier 起来后补 `ip rule`。
#
# 变量按你的环境改。下面用占位符，不要直接照搬。

set -u

ROOT="${ROOT:-/data/debian}"
ET="${ET:-/data/local/tmp/etcore}"
ET_CONF="${ET_CONF:-/data/local/tmp/easytier.conf}"
ET_LOG="${ET_LOG:-/data/local/tmp/et.log}"
DB_LOG="${DB_LOG:-/data/local/tmp/dropbear.log}"
TAR="${TAR:-/data/local/tmp/debian-rootfs.tar.gz}"
SSH_PORT="${SSH_PORT:-22}"

pidof_name() {
    ps -A -o PID,NAME 2>/dev/null | awk -v n="$1" '$2 == n { print $1; exit }'
}

# 1. rootfs 解包（首次）。
if [ ! -x "$ROOT/usr/sbin/dropbear" ]; then
    echo "[services] unpacking rootfs (first boot)"
    mkdir -p "$ROOT"
    if [ -f "$TAR" ]; then
        gzip -dc "$TAR" | tar x -C "$ROOT"
    else
        echo "[services] no rootfs tar at $TAR" >&2
        exit 1
    fi
    echo "[services] unpack done"
fi

# 2. 挂载（幂等）。
grep -q " $ROOT/proc proc " /proc/mounts 2>/dev/null || {
    mkdir -p "$ROOT/proc"; mount -t proc proc "$ROOT/proc";
}
grep -q " $ROOT/sys sysfs " /proc/mounts 2>/dev/null || {
    mkdir -p "$ROOT/sys"; mount -t sysfs sysfs "$ROOT/sys";
}
grep -q " $ROOT/dev " /proc/mounts 2>/dev/null || {
    mkdir -p "$ROOT/dev"; mount -o bind /dev "$ROOT/dev";
}
# 非递归 bind 不会带过来 /dev/pts，chroot 里 openpty 会失败。
mkdir -p "$ROOT/dev/pts"
grep -q " $ROOT/dev/pts devpts " /proc/mounts 2>/dev/null || \
    mount -t devpts devpts "$ROOT/dev/pts" -o mode=620,ptmxmode=666
grep -q " $ROOT/data " /proc/mounts 2>/dev/null || {
    mkdir -p "$ROOT/data"; mount -o bind /data "$ROOT/data";
}
grep -q " $ROOT/sdcard " /proc/mounts 2>/dev/null || {
    mkdir -p "$ROOT/sdcard"; mount -o bind /data/media/0 "$ROOT/sdcard";
}

# 3. dropbear（幂等）。-F 前台 + setsid/nohup 彻底脱离 root 通道会话。
if [ -z "$(pidof_name dropbear)" ]; then
    echo "[services] starting dropbear :$SSH_PORT"
    setsid nohup chroot "$ROOT" /usr/sbin/dropbear -F -R -E \
        -p "$SSH_PORT" >"$DB_LOG" 2>&1 &
fi

# 4. easytier（幂等）。Android 策略路由缺 lookup main，补规则。
ip rule show 2>/dev/null | grep -q '28000:' || \
    ip rule add pref 28000 lookup main
if [ -z "$(pidof_name etcore)" ]; then
    echo "[services] starting easytier"
    setsid nohup "$ET" -c "$ET_CONF" >"$ET_LOG" 2>&1 &
    sleep 3
fi

echo "[services] done: dropbear=$(pidof_name dropbear) easytier=$(pidof_name etcore)"
