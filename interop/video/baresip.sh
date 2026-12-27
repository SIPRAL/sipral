#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral
#
# Runs baresip as Fedora packages it (baresip, baresip-vp8, baresip-snapshot)
# for interop/video/partners.sh: it answers every call by itself, its camera
# is its own test picture (the `fakevideo` module), its microphone a tone, and
# its console is on UDP 127.0.0.1:5555, where it is told to dial and to save
# the picture it shows and the one it sends. The process becomes baresip, the
# container's PID 1.
set -eu
mkdir -p /tmp/bs
cat >/tmp/bs/config <<CONFIG
sip_listen		0.0.0.0:5060
audio_player		aufile,/tmp/heard.wav
audio_source		ausine,440
audio_alert		aufile,/tmp/alert.wav
video_source		fakevideo,nil
video_display		fakevideo,nil
video_size		640x360
video_bitrate		900000
video_fps		25
module_path		/usr/lib64/baresip/modules
module			g711.so
module			auconv.so
module			auresamp.so
module			ausine.so
module			aufile.so
module			vp8.so
module			fakevideo.so
module			snapshot.so
module			cons.so
module_app		account.so
module_app		menu.so
cons_listen		127.0.0.1:5555
CONFIG
printf '<sip:baresip@0.0.0.0>;regint=0;answermode=auto\n' >/tmp/bs/accounts
exec baresip -f /tmp/bs -c
