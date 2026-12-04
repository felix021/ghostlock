#!/bin/bash
# 07-keeper.sh — host 侧 keeper 模板。
#
# 职责：
#   每 2 分钟巡检一次，把手机从任意状态推进到「root + 服务在线」。
#   手机不在 -> 等；无 root -> 重新打；有 root -> 拉起 chroot/ssh/vpn。
#
# 用法：
#   export SERIAL=<adb序列号>
#   export ADB=adb
#   export EXPLOIT=/data/local/tmp/lp5
#   export PROFILE=/data/local/tmp/profile.bin
#   export REPL_SOCK=/data/local/tmp/.lsprivilege_repl
#   nohup bash 07-keeper.sh >/dev/null 2>&1 &
#
# 注意：
#   - 这是模板，路径、命令、服务名都要按你的设备改。
#   - 不要用 pkill -f；用精确的 pgrep/kill。
#   - OTA 关闭只改 /data，不碰系统分区。
#   - 生产环境建议用 systemd user service + linger，或 nohup + 日志轮转。

set -u

SERIAL="${SERIAL:?请设置 SERIAL}"
ADB="${ADB:-adb}"
EXPLOIT="${EXPLOIT:-/data/local/tmp/lp5}"
PROFILE="${PROFILE:-/data/local/tmp/profile.bin}"
REPL_SOCK="${REPL_SOCK:-/data/local/tmp/.lsprivilege_repl}"
SERVICES="${SERVICES:-08-on-device-services.sh}"
LOG="${LOG:-$HOME/tmp/device-keeper.log}"

log() { echo "[$(date '+%F %T')] $*" >> "$LOG"; }

adb_shell() {
    timeout 15 "$ADB" -s "$SERIAL" shell "$1" 2>/dev/null | tr -d '\r'
}

adbd_present() {
    [ "$(timeout 10 "$ADB" -s "$SERIAL" get-state 2>/dev/null | tr -d '\r\n')" = "device" ]
}

# root 命令走 REPL（每连接 fork 一个 sh -i）。没有 REPL 的设备可以改成 su -c。
repl() {
    printf '%s\nexit\n' "$1" | timeout 20 "$ADB" -s "$SERIAL" shell \
        "nc -U $REPL_SOCK 2>&1" 2>/dev/null
}

is_root() {
    repl 'echo KEEPER_PROBE=$(id -u)' 2>/dev/null | grep -q 'KEEPER_PROBE=0'
}

enforce() {
    adb_shell 'getenforce 2>/dev/null'
}

# 只改 /data 的 OTA 关闭。MIUI 需要同时卸载 updater。
disable_ota() {
    adb_shell 'settings put global ota_disable_automatic_update 1' >/dev/null 2>&1
    adb_shell 'pm uninstall --user 0 com.android.updater' >/dev/null 2>&1 || true
}

# 等系统稳定：启动风暴期 fork 速率很高，会抢走 exploit 的 mm_struct slab。
wait_for_quiet() {
    local prev cur rate i up wait_s
    up=$(adb_shell 'cat /proc/uptime' | awk '{print int($1)}')
    if [ -n "$up" ] && [ "$up" -lt 90 ]; then
        wait_s=$((90 - up))
        log "boot settle: uptime ${up}s, sleep ${wait_s}s"
        sleep "$wait_s"
    fi
    prev=$(adb_shell 'grep "^processes" /proc/stat' | awk '{print $2}')
    for i in $(seq 1 36); do
        sleep 5
        cur=$(adb_shell 'grep "^processes" /proc/stat' | awk '{print $2}')
        [ -z "$cur" ] && continue
        if [ -z "$prev" ]; then
            prev=$cur
            continue
        fi
        rate=$(( (cur - prev) / 5 ))
        log "settle: process-creation rate ${rate}/s (waited $((i * 5))s)"
        if [ "$rate" -lt 3000 ]; then
            log "system settled (rate ${rate}/s)"
            return 0
        fi
        prev=$cur
    done
    log "settle timeout, launching anyway"
}

root_once() {
    wait_for_quiet
    log "launch exploit"
    adb_shell "rm -rf /data/local/tmp/ksdump; \
        nohup $EXPLOIT --load-prebuilt-profile $PROFILE \
        --dump-kernel-log /data/local/tmp/ksdump \
        >/data/local/tmp/rerun.txt 2>&1 </dev/null &" >/dev/null 2>&1

    local t
    for t in $(seq 1 60); do
        sleep 5
        if ! adbd_present; then
            log "device rebooted/offline during exploit (t=$((t * 5))s)"
            break
        fi
        if is_root; then
            log "SUCCESS"
            return 0
        fi
    done
    return 1
}

root_with_retry() {
    local attempt
    for attempt in 1 2 3 4 5; do
        log "root attempt $attempt"
        root_once && return 0
        log "attempt $attempt failed, wait for device"
        local t
        for t in $(seq 1 60); do
            sleep 5
            adbd_present && break
        done
        sleep 10
    done
    return 1
}

# 设备侧的幂等服务脚本：chroot + dropbear + easytier + 路由规则。
# 08 必须在设备上以 root 跑，不能在 host 上跑。优先从 keeper 同目录推一份，
# 推不上去就假设 /data/local/tmp 里已经有。
services_up() {
    local src
    for src in "$(dirname "$0")/$SERVICES" "./$SERVICES"; do
        if [ -f "$src" ]; then
            "$ADB" -s "$SERIAL" push "$src" "/data/local/tmp/$SERVICES" \
                >/dev/null 2>&1 || true
            break
        fi
    done
    repl "sh /data/local/tmp/$SERVICES" >> "$LOG" 2>&1
}

while :; do
    if ! adbd_present; then
        log "phone absent"
        sleep 60
        continue
    fi

    disable_ota

    if is_root; then
        log "rooted -> services up"
        services_up
    else
        log "not rooted -> re-root"
        root_with_retry || log "root failed after retries"
        if is_root; then
            services_up
        fi
    fi

    sleep 120
done
