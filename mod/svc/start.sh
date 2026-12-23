#!/system/bin/sh
# Non-root starter script invoked by hmgapid once sys.boot_completed=1 (or when enabled live).
# Defers cold-boot start past the 0..25 s Wireless projection connection runway.
if [ -r /proc/uptime ]; then
    read -r up _ < /proc/uptime
    up_s=${up%.*}
    if [ "${up_s:-0}" -lt 25 ]; then
        wait_s=$((25 - up_s))
        [ "$wait_s" -gt 0 ] && /system/bin/sleep "$wait_s"
    fi
fi
i=0
while [ "$i" -lt 30 ]; do
    if [ -d /data/data/bvm02.app ] || /system/bin/pm path bvm02.app >/dev/null 2>&1; then
        out=$(/system/bin/am startservice --user 0 -n bvm02.app/.Bvm02SyncService 2>&1)
        case "$out" in
            *Error*|*Exception*|*not\ exist*) ;;
            *) exit 0 ;;
        esac
    fi
    i=$((i + 1))
    /system/bin/sleep 2
done
/system/bin/am startservice --user 0 -n bvm02.app/.Bvm02SyncService
