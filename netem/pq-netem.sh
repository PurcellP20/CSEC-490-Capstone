#!/bin/sh
# Shape only the TLS test traffic with tc netem. Run as root (orchestrate.py does this).
#
#   pq-netem.sh apply NAME PEER server|client RATE_KBIT DELAY_MS LOSS_PCT TIMEOUT_S PORT...
#   pq-netem.sh status
#   pq-netem.sh clear
#
# Settings apply to traffic leaving this machine: "server" matches packets from the test
# ports to PEER, "client" matches packets to the test ports on PEER. Everything else (SSH
# included) is left unshaped. A systemd timer clears the shaping after TIMEOUT_S seconds.
set -eu
STATE=${PQ_NETEM_STATE:-/run/pq-netem.state}
SELF=${PQ_NETEM_SELF:-/usr/local/sbin/pq-netem.sh}
TIMER=pq-netem-clear

state() { sed -n "s/^$1=//p" "$STATE"; }

restore() {
    [ -f "$STATE" ] || { echo "no shaping active"; return 0; }
    dev=$(state dev)
    tc qdisc del dev "$dev" root 2>/dev/null || true
    for f in $(state offloads); do ethtool -K "$dev" "$f" on || true; done
    sysctl -qw net.ipv4.tcp_no_metrics_save="$(state metrics)" || true
    ip tcp_metrics flush >/dev/null 2>&1 || true
    rm -f "$STATE"
    echo "shaping cleared on $dev"
}

stop_timer() {
    systemctl stop "$TIMER.timer" 2>/dev/null || true
    systemctl reset-failed "$TIMER.timer" "$TIMER.service" 2>/dev/null || true
}

apply() {
    name=$1 peer=$2 role=$3 rate=$4 delay=$5 loss=$6 timeout=$7
    shift 7
    case $role in server) match=sport ;; client) match=dport ;; *) echo "bad role $role" >&2; exit 2 ;; esac
    for cmd in tc ip ethtool sysctl systemd-run; do
        command -v "$cmd" >/dev/null || { echo "missing command: $cmd" >&2; exit 1; }
    done
    dev=$(ip -o route get "$peer" | sed -n 's/.* dev \([^ ]*\).*/\1/p')
    [ -n "$dev" ] && [ "$dev" != lo ] || { echo "no network interface towards $peer" >&2; exit 1; }

    stop_timer
    restore >/dev/null
    [ "$(readlink -f "$0")" = "$(readlink -f "$SELF")" ] || install -m 755 "$0" "$SELF"

    # Segmentation offloads hand netem oversized packets, which distorts rate and loss.
    offloads=
    features=$(ethtool -k "$dev")
    for pair in tso:tcp-segmentation-offload gso:generic-segmentation-offload \
                gro:generic-receive-offload; do
        if echo "$features" | grep -q "^${pair#*:}: on"; then offloads="$offloads ${pair%:*}"; fi
    done
    # Saved first, so that "clear" can undo a partly applied setup.
    {
        echo "profile=$name"
        echo "dev=$dev"
        echo "offloads=$offloads"
        echo "metrics=$(sysctl -n net.ipv4.tcp_no_metrics_save)"
    } > "$STATE"
    chmod 644 "$STATE"
    trap 'echo "apply failed, undoing" >&2; restore >&2' EXIT

    # No timer, no shaping: this is what recovers a VM if the client disappears.
    systemd-run --quiet --unit="$TIMER" --on-active="${timeout}s" "$SELF" clear

    for f in $offloads; do ethtool -K "$dev" "$f" off; done
    # Stop Linux carrying congestion state from one connection to the next.
    sysctl -qw net.ipv4.tcp_no_metrics_save=1
    ip tcp_metrics flush >/dev/null 2>&1 || true

    # Four bands; the default priomap only uses the first three, so only filtered
    # packets reach the netem band.
    tc qdisc replace dev "$dev" root handle 1: prio bands 4 \
        priomap 1 2 2 2 1 2 0 0 1 1 1 1 1 1 1 1
    tc qdisc add dev "$dev" parent 1:4 handle 40: netem \
        delay "${delay}ms" loss "${loss}%" rate "${rate}kbit"
    for port in "$@"; do
        tc filter add dev "$dev" protocol ip parent 1: prio 1 u32 \
            match ip dst "$peer/32" match ip "$match" "$port" 0xffff flowid 1:4
    done
    trap - EXIT
    echo "profile $name on $dev: ${rate} kbit/s, ${delay} ms, ${loss}% loss (clears in ${timeout}s)"
}

case ${1:-} in
    apply) shift; apply "$@" ;;
    clear) restore; stop_timer ;;
    status)
        if [ -f "$STATE" ]; then
            cat "$STATE"
            tc -s qdisc show dev "$(state dev)"
        else
            echo "no shaping active"
        fi ;;
    *) echo "usage: $0 apply|status|clear" >&2; exit 2 ;;
esac
