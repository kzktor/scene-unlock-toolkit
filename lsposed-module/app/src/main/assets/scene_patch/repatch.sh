#!/system/bin/sh
# ============================================================
# scene-daemon 内存热补丁 —— 重打脚本 v5（配置驱动，跨版本）
#
# 用法: su -c "sh /data/local/tmp/scene_patch/repatch.sh"
# 依赖: /data/local/tmp/scene_patch/{memfd_patched.bin, mempoke2, patch.conf}
#
# 每换一个 Scene 版本，只需用 daemon-patch/scene_adapt.py 从 dump 重新生成
#   memfd_patched.bin + patch.conf 并推回手机，本脚本无需改动。
# ============================================================
DIR=/data/local/tmp/scene_patch
IMG=$DIR/memfd_patched.bin
POKE=$DIR/mempoke2
CONF=$DIR/patch.conf

# ---- 默认值（N1 2026.10 Alpha10），patch.conf 会覆盖 ----
IMGSZ=2854912
OFF_SC=0x2b8938
OFF_S1=0x1e554c
OFF_S2=0x1e3b40
DAEMON_NAME=scene-daemon

# patch.conf 由 PC 生成，可能带 CRLF；先去掉 \r 再 source
if [ -f "$CONF" ]; then
    tr -d '\r' < "$CONF" > "$DIR/.conf" 2>/dev/null && . "$DIR/.conf"
    rm -f "$DIR/.conf"
fi
DAEMON_NAME=$(echo "$DAEMON_NAME" | tr -d '\r')

if [ ! -f "$IMG" ] || [ ! -f "$POKE" ]; then
    echo "[!] missing $IMG or $POKE"
    exit 1
fi

PID=$(pgrep -o "$DAEMON_NAME")
if [ -z "$PID" ]; then
    echo "[!] $DAEMON_NAME not running, start Scene first"
    exit 1
fi

# 选最大的 r-xs memfd 映射（v4 起 stub + text 两个 memfd）
grep -a "memfd" /proc/$PID/maps | grep "r-xs" > "$DIR/.maps"
B=""; BSZ=0
while read -r ADDR REST; do
    S=${ADDR%%-*}; E=${ADDR#*-}
    SZ=$(( 0x$E - 0x$S ))
    if [ "$SZ" -gt "$BSZ" ]; then BSZ=$SZ; B=$S; fi
done < "$DIR/.maps"
rm -f "$DIR/.maps"
if [ -z "$B" ]; then
    echo "[!] memfd code mapping not found"
    exit 1
fi

ENT=$(ls /proc/$PID/map_files/ 2>/dev/null | grep "^$B" | head -1)
if [ -z "$ENT" ]; then
    echo "[!] map_files entry missing (base=$B)"
    exit 1
fi
M="/proc/$PID/map_files/$ENT"
echo "[*] pid=$PID base=0x$B map=$M size=$BSZ img=$IMGSZ"

# 1) 版本安全校验，然后整段覆写补丁快照
cat "$M" > "$DIR/.cur.bin" 2>/dev/null
CURSZ=$(wc -c < "$DIR/.cur.bin" 2>/dev/null)
if [ "$CURSZ" != "$IMGSZ" ]; then
    echo "[!] memfd size unexpected ($CURSZ != $IMGSZ), abort"
    rm -f "$DIR/.cur.bin"
    exit 1
fi
DIFF=$(cmp -l "$DIR/.cur.bin" $IMG 2>/dev/null | wc -l)
rm -f "$DIR/.cur.bin"
if [ "$DIFF" -gt 400 ]; then
    echo "[!] daemon code differs from patch baseline by $DIFF bytes (>400),"
    echo "    Scene probably updated its daemon, abort to avoid corruption"
    echo "    -> re-adapt: daemon-patch/adapt.md"
    exit 2
fi
dd if=$IMG of="$M" bs=4096 conv=notrunc 2>/dev/null
echo "[*] baseline check ok (diff=$DIFF), image written ($IMGSZ bytes)"

# 2) 逐线程 ptrace 注入：跑 icache 失效 shellcode
SC=$(awk -v s=$((0x$B)) 'BEGIN{printf "%x", s+'$OFF_SC'}')
A1=$(awk -v s=$((0x$B)) 'BEGIN{printf "%x", s+'$OFF_S1'}')
A2=$(awk -v s=$((0x$B)) 'BEGIN{printf "%x", s+'$OFF_S2'}')

OK=0
for TID in $(ls /proc/$PID/task/); do
    ST=$(awk '{print $3}' /proc/$PID/task/$TID/stat 2>/dev/null)
    echo "[*] try thread $TID (state=$ST) ..."
    if $POKE $TID $SC $A1 $A2 $SC $SC; then
        OK=1
        echo "[+] thread $TID injected ok"
        break
    fi
    kill -CONT $TID 2>/dev/null
    sleep 0.3
done

kill -CONT $PID 2>/dev/null

if [ $OK -eq 1 ]; then
    echo "[+] patch applied (icache flushed)"
else
    echo "[!] all thread injections failed"
    exit 3
fi

ss -tlnp 2>/dev/null | grep -q 14754 && echo "[+] TCP 14754 listening" || echo "[!] 14754 not listening (idle daemon is fine, restart app to wake it)"
exit 0
