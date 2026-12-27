#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral
#
# Runs linphonec, the console client of Debian's linphone-cli package, for
# interop/video/partners.sh: it answers every call by itself (-a) with its
# video on (-V), its camera is the still picture /films/still.jpg, and its console is on a named pipe, where it is told to dial and to
# save the picture it shows. The process becomes linphonec, the container's
# PID 1.
set -eu
mkdir -p /root/.local/share/linphone
printf '[sip]\nsip_port=5060\nsip_tcp_port=0\nsip_tls_port=0\n' >/tmp/linphonerc
printf '[video]\nenabled=1\nautomatically_initiate=1\nautomatically_accept=1\n' >>/tmp/linphonerc
mkfifo /tmp/in
{
    sleep 2
    printf 'soundcard use files\n'
    printf 'webcam use StaticImage: Static picture\n'
    printf 'staticpic set /films/still.jpg\n'
    exec sleep 2147483647
} >/tmp/in &
exec linphonec -a -V -c /tmp/linphonerc -d 0 </tmp/in
