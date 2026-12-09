# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral
#
# A NAT for the lab, and the machine behind it.
#
# The lab's containers all sit on one bridge and see each other's real
# addresses, so a STUN server there tells every client the address it already
# has, and a flow that checked "the Contact is what STUN said" would pass with
# STUN switched off. This image is what puts a translation in the way: run as
# `natbox` (interop/compose.yaml) it has one leg on the lab network and one on
# `inside`, forwards between them and masquerades whatever leaves by the lab
# leg (interop/nat/route.sh); run a second time by scripts/lab.sh's own `nat`
# step, it is the host behind that NAT, with nothing on `inside` but a default
# route through the box. Same image both times because both need exactly
# `ip`, and the harness needs nothing else a slim Debian lacks; `conntrack`
# is the NAT's alone, for the `nat-lose` step.
#
# The same digest interop/baresip/Dockerfile builds from, so the two images
# the lab builds itself start from one pinned base.

FROM debian:trixie-slim@sha256:a29215f6a35e51e22adffa17f89e9d2ef06214e64a2bad10d765c46aea49f11f

RUN apt-get update && apt-get install -y --no-install-recommends \
        conntrack iproute2 iptables \
    && rm -rf /var/lib/apt/lists/*

COPY route.sh /usr/local/bin/sipral-nat-route
# what the `nat-lose` step does to the NAT: forget its mappings, or move
# them to other ports (lose.sh)
COPY lose.sh /usr/local/bin/sipral-nat-lose
