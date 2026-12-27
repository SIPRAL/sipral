#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral
#
# Runs baresip as Fedora packages it (baresip, baresip-opus, baresip-g722)
# for interop/voice/lab.py: it answers every call by itself, its microphone
# is the lab's sample and its loudspeaker a file, both through its `aufile`
# module, and its console is on UDP 127.0.0.1:5555 so the lab can tell it to
# quit. Everything about how it receives -- its jitter buffer, its audio
# buffer -- is left as the package has it unless VOICE_CONFIG adds
# lines of its own, one per `;`, and VOICE_ACCOUNT parameters of its own to
# the account (`;medianat=ice`).
#
# The registrar is given by address (`outbound`), as in
# interop/compare/baresip.sh: by name, baresip spends about ten seconds on
# SRV and NAPTR lookups through Docker's resolver first. Environment:
# VOICE_USER, VOICE_PASS, VOICE_REGISTRAR (an address). The process becomes
# baresip, the container's PID 1.
set -eu
mkdir -p /tmp/bs
cat >/tmp/bs/config <<CONFIG
sip_listen		0.0.0.0:5060
audio_player		aufile,/out/heard.wav
audio_source		aufile,/voice/mic16000.wav
audio_alert		aufile,/tmp/alert.wav
module_path		/usr/lib64/baresip/modules
module			opus.so
module			g722.so
module			g711.so
module			auconv.so
module			auresamp.so
module			aufile.so
module			cons.so
module_app		account.so
module_app		menu.so
cons_listen		127.0.0.1:5555
CONFIG
printf '%s\n' "${VOICE_CONFIG:-}" | tr ';' '\n' >>/tmp/bs/config
printf '<sip:%s@asterisk>;auth_pass=%s;outbound="sip:%s";answermode=auto%s\n' \
    "$VOICE_USER" "$VOICE_PASS" "$VOICE_REGISTRAR" "${VOICE_ACCOUNT:-}" >/tmp/bs/accounts
exec baresip -f /tmp/bs -c
