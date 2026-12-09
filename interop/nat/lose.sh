#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral
#
# What scripts/lab.sh's `nat-lose` step does to the lab's NAT (route.sh), run
# inside it with `docker exec`:
#
#   sipral-nat-lose forget        every mapping and every filter entry
#                                 forgotten at once, as a router does when it
#                                 restarts or its table overflows; the next
#                                 datagram out makes a new mapping, at the
#                                 same port, since route.sh's SNAT is fixed
#   sipral-nat-lose move SIP RTP  the same, with the two sockets route.sh
#                                 moves now leaving from outside ports SIP and
#                                 RTP instead: a NAT that hands a flow it has
#                                 forgotten a new port, which RFC 4787 allows
#                                 (REQ-1 asks the same port only while the
#                                 mapping lives)
#
# Only this container's own table is touched: conntrack is per network
# namespace.
set -eu

asterisk=$(getent hosts asterisk | cut -d' ' -f1)
lab=$(ip -o route get "$asterisk" | sed -n 's/.* dev \([^ ]*\).*/\1/p')
outside=$(ip -o -4 addr show dev "$lab" | sed -n 's/.* inet \([0-9.]*\)\/.*/\1/p')

case "${1:-}" in
forget)
    ;;
move)
    [ $# -eq 3 ] || { echo "usage: sipral-nat-lose move SIP-PORT RTP-PORT"; exit 2; }
    iptables -t nat -R POSTROUTING 1 -o "$lab" -p udp --sport 5062 -j SNAT --to-source "$outside:$2"
    iptables -t nat -R POSTROUTING 2 -o "$lab" -p udp --sport 40062 -j SNAT --to-source "$outside:$3"
    ;;
*)
    echo "usage: sipral-nat-lose forget | move SIP-PORT RTP-PORT"
    exit 2
    ;;
esac
conntrack -F 2>/dev/null
echo "nat: forgot every mapping${2:+, 5062 now as $outside:$2 and 40062 as $outside:${3:-}}"
