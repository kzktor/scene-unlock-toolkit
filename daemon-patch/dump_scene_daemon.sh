#!/system/bin/sh
export PATH=/system/bin:/system/xbin:/vendor/bin:/odm/bin:/data/adb/ksu/bin:$PATH
# ============================================================
# scene-daemon 运行态 dump 采集（适配新版本 Scene 的第一步）
#
# 用法:
#   adb push dump_scene_daemon.sh /data/local/tmp/
#   adb shell su -c 'sh /data/local/tmp/dump_scene_daemon.sh'
#   adb pull /data/local/tmp/scene_dump/<stamp> ./scene_dump
#
# 产物 scene_dump/<stamp>/:
#   maps.txt     该进程全部映射
#   map_<n>.bin  可读映射的原始内容（r-x 代码段 / r-- rodata，来自 map_files）
#   index.tsv    start<TAB>end<TAB>perms<TAB>idx<TAB>name
#
# 说明：daemon 的解压镜像不全在 memfd 里 —— 代码段是 memfd，rodata/data 是匿名映射，
# 所以必须把可读的匿名映射也抓下来，否则定位器拿不到裁决字符串。
# ============================================================
NAME=${1:-scene-daemon}
STAMP=$(date +%Y%m%d_%H%M%S)
OUT=/data/local/tmp/scene_dump/$STAMP
PID=$(pgrep -o "$NAME")
if [ -z "$PID" ]; then
    echo "[!] $NAME not running. 打开 Scene 主页后再跑本脚本"
    exit 1
fi
mkdir -p "$OUT"
cp /proc/$PID/maps "$OUT/maps.txt" 2>/dev/null || { echo "[!] cannot read maps"; exit 1; }
echo "[*] pid=$PID out=$OUT"

# 冻结进程，让代码段/数据段自洽（结束前一定 CONT）
kill -STOP $PID 2>/dev/null

: > "$OUT/index.tsv"
IDX=0
TOT=0

while read -r ADDR PERMS OFFS DEV INODE MNAME; do
    case "$ADDR" in *-*) ;; *) continue ;; esac
    case "$PERMS" in
        *r*) ;;
        *) continue ;;
    esac
    case "$PERMS" in
        ---*) continue ;;
    esac
    case "$MNAME" in
        *"[vvar]"*|*"[vdso]"*|*"[vsyscall]"*|*"[stack]"*|*"[heap]"*) continue ;;
        *"/dev/binder"*|*"/dev/__properties__"*|*"kgsl"*|*"dmabuf"*) continue ;;
    esac
    S=${ADDR%%-*}; E=${ADDR#*-}
    SZ=$(( 0x$E - 0x$S ))
    [ "$SZ" -le 0 ] && continue
    [ "$SZ" -gt 16777216 ] && continue
    D="/proc/$PID/map_files/$ADDR"
    if [ -L "$D" ] && cat "$D" > "$OUT/map_$IDX.bin" 2>/dev/null; then
        SZ2=$(wc -c < "$OUT/map_$IDX.bin")
        if [ "$SZ2" -gt 0 ]; then
            printf '%s\t%s\t%s\t%s\t%s\n' "$S" "$E" "$PERMS" "$IDX" "${MNAME:-anon}" >> "$OUT/index.tsv"
            echo "    [$IDX] $ADDR $PERMS $SZ2B ${MNAME:-anon}" >&2
            TOT=$((TOT+SZ2))
            IDX=$((IDX+1))
            continue
        fi
    fi
    rm -f "$OUT/map_$IDX.bin"
done < "$OUT/maps.txt"

kill -CONT $PID 2>/dev/null

echo "[+] done: $IDX mappings, $TOT bytes -> $OUT"
echo "    pull: adb pull $OUT ."
echo "    next: python scene_adapt.py locate <dir>"
