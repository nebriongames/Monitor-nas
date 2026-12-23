# -*- coding: utf-8 -*-
import time

from metrics import cpu_core_average, cpu_hot_sequence


def test_cpu_core_average():
    temps = [
        {"label": "Core 0", "temp_c": 50.0},
        {"label": "Core 1", "temp_c": 54.0},
        {"label": "Package id 0", "temp_c": 70.0},
    ]
    avg, n = cpu_core_average(temps)
    assert n == 2
    assert avg == 52.0


def test_cpu_core_average_empty():
    avg, n = cpu_core_average([{"label": "Tctl", "temp_c": 61.0}])
    assert avg is None and n == 0


def test_three_consecutive_above_59():
    now = time.time()
    bucket = int(now // 60)
    samples = [(bucket - 2, 60.1), (bucket - 1, 61.0), (bucket, 59.5)]
    seq, last = cpu_hot_sequence(samples, now=now, limit=59.0)
    assert len(seq) == 3
    assert last[1] == 59.5


def test_sequence_breaks_at_59_or_below():
    now = time.time()
    bucket = int(now // 60)
    samples = [(bucket - 2, 60.0), (bucket - 1, 59.0), (bucket, 62.0)]
    seq, _ = cpu_hot_sequence(samples, now=now, limit=59.0)
    assert len(seq) == 1
    assert seq[0][1] == 62.0
