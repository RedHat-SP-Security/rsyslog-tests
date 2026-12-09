#!/bin/bash
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
#
# RHEL-305183 experiment: NetworkManager dispatcher `denied { sys_admin }`
# pipe2 AVCs under fs.file-max pressure.
#
# Deterministic micro-reproducer: steps the fs.file-max limit up and down
# around the current allocated file count while triggering the NM dispatcher
# chain, and collects AVC/SYSCALL records per leg:
#   baseline     - default fs.file-max, dispatcher runs
#   watermark    - fs.file-max set just above current allocated files
#   over_hard    - fs.file-max set below current allocated files
#   restored     - original fs.file-max restored (control)
#
# The test always exits 0 - denials are the *expected outcome* under
# pressure, not a test failure. Everything is restored via trap.
#
# ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

NR_ALLOC() { awk '{print $1}' /proc/sys/fs/file-nr; }
CUR_MAX()  { cat /proc/sys/fs/file-max; }
ORIG_MAX=$(CUR_MAX)
IFACE=$(ip -o -4 route show default | awk '{print $5}')
SCRIPT=/usr/lib/NetworkManager/dispatcher.d/20-chrony-dhcp
DUMMY_CONN=dp305183

restore() {
    sysctl -q -w fs.file-max="$ORIG_MAX"
    auditctl -d always,exit -F arch=b64 -S all 2>/dev/null
    auditctl -d always,exit -F arch=b32 -S all 2>/dev/null
    nmcli connection delete "$DUMMY_CONN" >/dev/null 2>&1
}
trap restore EXIT

banner() { echo; echo "################ $*"; }

banner "ENVIRONMENT"
date -u
uname -a
rpm -q kernel selinux-policy NetworkManager chrony audit policycoreutils || true
sestatus || true
echo "IFACE=$IFACE"
echo "file-max=$ORIG_MAX"
echo "file-nr (allocated, unused?, max): $(cat /proc/sys/fs/file-nr)"
echo "SCRIPT=$SCRIPT  exists=$([ -f "$SCRIPT" ] && echo yes || echo no)"
systemctl is-active auditd || systemctl start auditd

# A dummy NM connection lets us raise dispatcher runs without touching
# the primary (SSH) link.
if nmcli connection add type dummy ifname dp305183 con-name "$DUMMY_CONN" \
     ipv4.method disabled ipv6.method disabled autoconnect no >/dev/null 2>&1; then
    echo "dummy connection $DUMMY_CONN added"
else
    echo "WARN: could not add dummy connection (continuing with reapply + runcon only)"
fi

# full auditing so SYSCALL/PROCTITLE records attach to the AVCs
auditctl -a always,exit -F arch=b64 -S all 2>/dev/null
auditctl -a always,exit -F arch=b32 -S all 2>/dev/null
echo "audit rules active: $(auditctl -l 2>/dev/null | wc -l)"

LEG() {
    local TAG="$1"
    local T0
    T0=$(LC_ALL=C date '+%m/%d/%y %H:%M:%S')
    sleep 1
    banner "LEG $TAG : file-nr(allocated)=$(NR_ALLOC) file-max=$(CUR_MAX) since=$T0"

    # realistic full dispatcher chain: NetworkManager_t -> nm-dispatcher -> scripts
    nmcli connection up   "$DUMMY_CONN" >/dev/null 2>&1
    sleep 2
    nmcli connection down "$DUMMY_CONN" >/dev/null 2>&1
    sleep 1
    nmcli device reapply "$IFACE" >/dev/null 2>&1
    sleep 2

    # deterministic in-domain trigger of the chrony dispatcher script
    if command -v runcon >/dev/null; then
        runcon system_u:system_r:NetworkManager_dispatcher_chronyc_t:s0 \
            "$SCRIPT" "$IFACE" dhcp4-change >/dev/null 2>&1
        echo "runcon rc=$? (0 = script ran in chronyc dispatcher domain)"
    else
        echo "runcon not available"
    fi

    sleep 1
    # proof the dispatcher actually ran
    journalctl -u NetworkManagerDispatcher --since "$T0" --no-pager 2>/dev/null | tail -3

    local OUT
    OUT="/tmp/leg_${TAG}.txt"
    ausearch -i -m AVC -ts "$T0" > "$OUT" 2>/dev/null
    if [ -s "$OUT" ]; then
        echo "---- AVC records in leg $TAG:"
        cat "$OUT"
        echo "---- RESULT[$TAG]: denials=$(grep -c 'denied' "$OUT") sys_admin=$(grep -c '{ sys_admin }' "$OUT") failed_syscalls=$(grep -c 'success=no' "$OUT")"
    else
        echo "---- RESULT[$TAG]: no AVC denials"
    fi
}

LEG baseline

A=$(NR_ALLOC)
sysctl -q -w fs.file-max=$((A + 16))
LEG watermark

B=$(NR_ALLOC)
sysctl -q -w fs.file-max=$((B - 128))
LEG over_hard

restore
LEG restored

banner "SUMMARY"
for f in /tmp/leg_*.txt; do
    [ -e "$f" ] || continue
    TAG=$(basename "$f" .txt)
    DEN=$(grep -c 'denied' "$f")
    SYS=$(grep -c '{ sys_admin }' "$f")
    FAILS=$(grep -c 'success=no' "$f")
    echo "LEG $TAG: denials=$DEN sys_admin=$SYS failed_syscalls=$FAILS"
done
echo
echo "file-max restored to: $(CUR_MAX) (original: $ORIG_MAX)"

exit 0
