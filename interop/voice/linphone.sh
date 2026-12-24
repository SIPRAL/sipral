#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral
#
# Runs linphonec, the console client of Debian's linphone-cli package, for
# interop/voice/lab.py: it answers every call by itself (-a), and its console
# is on a named pipe, so the lab can type at it what a user would once it
# has registered -- `soundcard use files`, `play` for its microphone and
# `record` for its earpiece. Environment: VOICE_USER, VOICE_PASS,
# VOICE_REGISTRAR (an address). The process becomes linphonec, the
# container's PID 1.
set -eu
mkdir -p /root/.local/share/linphone
cat >/tmp/linphonerc <<CONFIG
[sip]
sip_port=5060
sip_tcp_port=0
sip_tls_port=0
default_proxy=0

[proxy_0]
reg_proxy=<sip:$VOICE_REGISTRAR;transport=udp>
reg_identity=sip:$VOICE_USER@asterisk
reg_expires=3600
reg_sendregister=1

[auth_info_0]
username=$VOICE_USER
passwd=$VOICE_PASS
CONFIG
mkfifo /tmp/in
sleep 2147483647 >/tmp/in &
exec linphonec -a -c /tmp/linphonerc -d 0 </tmp/in
