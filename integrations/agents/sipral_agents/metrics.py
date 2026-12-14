# SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Sipral-Commercial
# Copyright (c) 2026 Sipral

"""Counters, gauges and histograms in the Prometheus text format (version
0.0.4), written here rather than taken from a client library: a bridge
needs a dozen series, and the format is a few lines of text each."""

from __future__ import annotations

import math
from collections.abc import Iterable

__all__ = ["Metrics"]

#: Histogram buckets for times in seconds: a reply under 300 ms feels
#: immediate on a phone, over 2 s feels broken.
SECOND_BUCKETS = (0.1, 0.2, 0.3, 0.5, 0.75, 1.0, 1.5, 2.0, 3.0, 5.0)

Labels = tuple[tuple[str, str], ...]


def _labels(labels: dict[str, str]) -> Labels:
    return tuple(sorted((key, str(value)) for key, value in labels.items()))


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _series(name: str, labels: Labels, extra: Iterable[tuple[str, str]] = ()) -> str:
    pairs = [*labels, *extra]
    if not pairs:
        return name
    inside = ",".join(f'{key}="{_escape(value)}"' for key, value in pairs)
    return f"{name}{{{inside}}}"


def _number(value: float) -> str:
    if math.isinf(value):
        return "+Inf" if value > 0 else "-Inf"
    if float(value).is_integer():
        return str(int(value))
    return repr(float(value))


class Metrics:
    """A registry: :meth:`describe` each metric once, then :meth:`add`,
    :meth:`set` and :meth:`observe` with labels; :meth:`render` is the
    ``/metrics`` page."""

    def __init__(self) -> None:
        self._kinds: dict[str, tuple[str, str]] = {}
        self._values: dict[str, dict[Labels, float]] = {}
        self._histograms: dict[str, dict[Labels, list[float]]] = {}
        self._buckets: dict[str, tuple[float, ...]] = {}

    def describe(
        self, name: str, kind: str, help_text: str, buckets: tuple[float, ...] = SECOND_BUCKETS
    ) -> None:
        if kind not in ("counter", "gauge", "histogram"):
            raise ValueError(f"{name}: a counter, a gauge or a histogram")
        self._kinds[name] = (kind, help_text)
        if kind == "histogram":
            self._histograms[name] = {}
            self._buckets[name] = tuple(sorted(buckets))
        else:
            self._values[name] = {}

    def add(self, name: str, amount: float = 1.0, **labels: str) -> None:
        series = self._values[name]
        key = _labels(labels)
        series[key] = series.get(key, 0.0) + amount

    def set(self, name: str, value: float, **labels: str) -> None:
        self._values[name][_labels(labels)] = value

    def get(self, name: str, **labels: str) -> float:
        return self._values[name].get(_labels(labels), 0.0)

    def observe(self, name: str, value: float, **labels: str) -> None:
        buckets = self._buckets[name]
        series = self._histograms[name].setdefault(_labels(labels), [0.0] * (len(buckets) + 2))
        for index, bound in enumerate(buckets):
            if value <= bound:
                series[index] += 1
        series[-2] += 1  # count
        series[-1] += value  # sum

    def render(self) -> str:
        lines: list[str] = []
        for name, (kind, help_text) in self._kinds.items():
            lines.append(f"# HELP {name} {help_text}")
            lines.append(f"# TYPE {name} {kind}")
            if kind == "histogram":
                buckets = self._buckets[name]
                for labels, series in self._histograms[name].items():
                    for index, bound in enumerate(buckets):
                        le = (("le", _number(bound)),)
                        lines.append(f"{_series(name + '_bucket', labels, le)} {_number(series[index])}")
                    inf = (("le", "+Inf"),)
                    lines.append(f"{_series(name + '_bucket', labels, inf)} {_number(series[-2])}")
                    lines.append(f"{_series(name + '_count', labels)} {_number(series[-2])}")
                    lines.append(f"{_series(name + '_sum', labels)} {_number(series[-1])}")
            else:
                for labels, value in self._values[name].items():
                    lines.append(f"{_series(name, labels)} {_number(value)}")
        return "\n".join(lines) + "\n"
