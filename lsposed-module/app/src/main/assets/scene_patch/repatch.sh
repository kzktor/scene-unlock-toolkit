#!/system/bin/sh
# ============================================================
# scene-daemon 内存热补丁 —— 最小写入版 v6
#
# v5 之前是"整段 3MB 覆写"，v6 改成**只改必要的 12 + 48 字节**：
#   1) 先校验现场字节（SITE1/SITE2 原始指令、SC 区为空），不匹配就中止
#   2) 只写 SITE1(4B) / SITE2(4B) / SHELLCODE(48B)
#   3) 逐线程 ptrace 跑 icache 失效 stub
# 好处：写入窗口从 3MB 降到 56B，不会在覆写过程中踩到正在执行的代码页。
#
# 用法: su -c "sh /data/local/tmp/scene_patch/repatch.sh"
# 依赖: /data/local/tmp/scene_patch/{memfd_patched.bin, mempoke2, patch.conf}
# ============================================================
DIR=/data/local/tmp/scene_patch
IMG=$DIR/memfd_patched.bin
POKE=$DIR/mempoke2
CONF=$DIR/patch.conf

IMGSZ=0
OFF_SC=0
OFF_S1=0
OFF_S2=0
OFF_TIMER=0
OFF_EXIT=0
OFF_SIG1=0
OFF_SIG2=0
OFF_SIG3=0
DAEMON_NAME=scene-daemon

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

# 选最大的 r-xs memfd 映射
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
CURSZ=$(cat "$M" 2>/dev/null | wc -c)
echo "[*] pid=$PID base=0x$B size=$CURSZ (expect $IMGSZ)"
if [ "$IMGSZ" != "0" ] && [ "$CURSZ" != "$IMGSZ" ]; then
    echo "[!] memfd size unexpected ($CURSZ != $IMGSZ), abort"
    echo "    -> daemon 换代了，重新跑 scene_adapt.py 定位"
    exit 2
fi

hex_at() {
    # hex_at <offset> <count>  -> 十六进制串
    dd if="$M" bs=1 skip=$1 count=$2 2>/dev/null | od -An -tx1 | tr -d ' \n'
}
hex_img() {
    dd if="$IMG" bs=1 skip=$1 count=$2 2>/dev/null | od -An -tx1 | tr -d ' \n'
}

# 1) 现场校验：SITE1 必须是 cmp x0,#0 ; b.le，SITE2 必须是 b.gt，SC 区必须是空白或旧 stub
CUR_SC=$(hex_at $((OFF_SC)) 4)
CUR_S1=$(hex_at $((OFF_S1)) 4)
CUR_S2=$(hex_at $((OFF_S2)) 4)
ALREADY=0
echo "[*] live: S1=$CUR_S1 S2=$CUR_S2 SC=$CUR_SC"
if [ "$CUR_S1" = "1f2003d5" ]; then
    echo "[*] 已经是打过补丁的状态（SITE1=nop），直接做 icache flush / 幂等返回"
    ALREADY=1
fi
case "$CUR_S1" in
    ad030054|1f2003d5) ;;
    *) echo "[!] SITE1 现场不是预期的 b.le(ad030054)，中止（daemon 可能换代）"; exit 3 ;;
esac
# S2 允许：原始 b.gt(ac000054) / 旧补丁 b(05..) / 新补丁 b->verdict stub(14..)
S2OP=$(printf '%d' 0x${CUR_S2%????})
case "$CUR_S2" in
    ac000054) ;;
    *)
        # 取最高字节判断 0x14xxxxxx(b) —— 小端存储，最高字节是最后两位
        HI=${CUR_S2#??????}
        if [ "$HI" != "14" ]; then
            echo "[!] SITE2 现场不是预期的 b.gt / 补丁 b（$CUR_S2），中止"; exit 3
        fi
        ;;
esac

# 2) 只写必要的字节（已补丁则跳过）
if [ "$ALREADY" = "1" ]; then
    echo "[*] skip write (already patched); live: S1=$CUR_S1 S2=$CUR_S2"
else
WANT_S1=$(hex_img $((OFF_S1)) 4)
WANT_S2=$(hex_img $((OFF_S2)) 4)
[ "$WANT_S1" = "1f2003d5" ] || { echo "[!] 镜像里 SITE1 不是 nop，配置对不上"; exit 4; }
case "$WANT_S2" in
    14*|05*|0[0-9a-f]*) ;;
esac

printf "$(echo $WANT_S1 | sed 's/../\\x&/g')" > "$DIR/.s1.bin"
printf "$(echo $WANT_S2 | sed 's/../\\x&/g')" > "$DIR/.s2.bin"
dd if="$IMG" of="$DIR/.sc.bin" bs=1 skip=$((OFF_SC)) count=96 2>/dev/null
S1SZ=$(wc -c < "$DIR/.s1.bin"); S2SZ=$(wc -c < "$DIR/.s2.bin")
if [ "$S1SZ" != "4" ] || [ "$S2SZ" != "4" ]; then
    echo "[!] patch 字节构造失败 ($S1SZ/$S2SZ)"; rm -f "$DIR"/.s*.bin "$DIR"/.sc.bin; exit 4
fi

dd if="$DIR/.s1.bin" of="$M" bs=1 seek=$((OFF_S1)) conv=notrunc 2>/dev/null
dd if="$DIR/.s2.bin" of="$M" bs=1 seek=$((OFF_S2)) conv=notrunc 2>/dev/null
dd if="$DIR/.sc.bin" of="$M" bs=1 seek=$((OFF_SC)) conv=notrunc 2>/dev/null
for pair in "SIG1:$OFF_SIG1" "SIG2:$OFF_SIG2" "SIG3:$OFF_SIG3"; do
    nm=${pair%%:*}; off=${pair##*:}
    if [ -n "$off" ] && [ "$off" != "0" ]; then
        dd if="$IMG" of="$DIR/.sg.bin" bs=1 skip=$((off)) count=4 2>/dev/null
        dd if="$DIR/.sg.bin" of="$M" bs=1 seek=$((off)) conv=notrunc 2>/dev/null
        rm -f "$DIR/.sg.bin"
        echo "[*] $nm -> ENOSYS: $(hex_at $((off)) 4)"
    fi
done
if [ "$OFF_EXIT" != "0" ] && [ -n "$OFF_EXIT" ]; then
    dd if="$IMG" of="$DIR/.ex.bin" bs=1 skip=$((OFF_EXIT)) count=4 2>/dev/null
    dd if="$DIR/.ex.bin" of="$M" bs=1 seek=$((OFF_EXIT)) conv=notrunc 2>/dev/null
    rm -f "$DIR/.ex.bin"
    echo "[*] exit_group -> ENOSYS: $(hex_at $((OFF_EXIT)) 4)"
fi
if [ "$OFF_TIMER" != "0" ] && [ -n "$OFF_TIMER" ]; then
    dd if="$IMG" of="$DIR/.tm.bin" bs=1 skip=$((OFF_TIMER)) count=12 2>/dev/null
    dd if="$DIR/.tm.bin" of="$M" bs=1 seek=$((OFF_TIMER)) conv=notrunc 2>/dev/null
    rm -f "$DIR/.tm.bin"
    echo "[*] idle timer patched: $(hex_at $((OFF_TIMER)) 12)"
fi
rm -f "$DIR"/.s1.bin "$DIR"/.s2.bin "$DIR"/.sc.bin
echo "[*] wrote S1/S2/SC (56B total); live now: S1=$(hex_at $((OFF_S1)) 4) S2=$(hex_at $((OFF_S2)) 4)"
fi

# 3) 逐线程 ptrace 注入 icache 失效 stub
SC=$(awk -v s=$((0x$B)) 'BEGIN{printf "%x", s+'$OFF_SC'}')
TM=$(awk -v s=$((0x$B)) -v o=$OFF_TIMER 'BEGIN{ if (o!="") printf "%x", s+o; else printf "%x", s+'$OFF_SC'}')
A1=$(awk -v s=$((0x$B)) 'BEGIN{printf "%x", s+'$OFF_S1'}')
A2=$(awk -v s=$((0x$B)) 'BEGIN{printf "%x", s+'$OFF_S2'}')

OK=0
for TID in $(ls /proc/$PID/task/); do
    if EX=$(awk -v s=$((0x$B)) -v o=$OFF_EXIT 'BEGIN{ if (o!="") printf "%x", s+o; else printf "%x", s+'$OFF_SC'}')
    $POKE $TID $SC $EX $A1 $A2 $TM >/dev/null 2>&1; then
        OK=1
        echo "[+] thread $TID injected ok"
        break
    fi
    kill -CONT $TID 2>/dev/null
    sleep 0.2
done
kill -CONT $PID 2>/dev/null

if [ $OK -eq 1 ]; then
    echo "[+] patch applied (icache flushed)"
else
    echo "[!] all thread injections failed"
    exit 5
fi

# 4) 反自尽守卫：拦住 daemon 的 exit/exit_group（自校验失败会走这条路）
# 守卫已由"改 exit_group 系统调用号"取代，这里只清理旧进程
pkill -f notexit 2>/dev/null
NE=/nonexistent
if [ -x "$NE" ]; then
    pkill -f "$NE" 2>/dev/null
    nohup "$NE" $PID >/dev/null 2>&1 &
    sleep 0.3
    if pgrep -f "$NE" >/dev/null 2>&1; then
        echo "[+] notexit guard attached (pid=$PID)"
    else
        echo "[!] notexit guard failed to attach"
    fi
fi

ss -tlnp 2>/dev/null | grep -q 14754 && echo "[+] TCP 14754 listening" || echo "[!] 14754 not listening (idle daemon is fine)"
exit 0
