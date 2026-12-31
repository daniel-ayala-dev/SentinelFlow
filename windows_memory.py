"""Read Windows private resident memory without opening individual processes."""

import ctypes as ct
import re
from collections import Counter
from ctypes import wintypes as wt

MIB = 1024 * 1024
PDH_FMT_LARGE = 0x400
PDH_MORE_DATA = 0x800007D2


class CounterValue(ct.Structure):
    _fields_ = [("status", wt.DWORD), ("value", ct.c_longlong)]


class CounterItem(ct.Structure):
    _fields_ = [("instance", wt.LPWSTR), ("counter", CounterValue)]


def private_working_sets():
    """PDH delivers all instances in one query, including protected system processes."""
    pdh = ct.WinDLL("pdh.dll")
    query, counter = wt.HANDLE(), wt.HANDLE()
    size, count = wt.DWORD(), wt.DWORD()

    def check(status, expected=0):
        if status & 0xFFFFFFFF != expected:
            raise OSError(f"Windows memory counter failed ({status & 0xFFFFFFFF:#x})")

    check(pdh.PdhOpenQueryW(None, 0, ct.byref(query)))
    try:
        path = r"\Process(*)\Working Set - Private"
        check(pdh.PdhAddEnglishCounterW(query, path, 0, ct.byref(counter)))
        check(pdh.PdhCollectQueryData(query))
        args = (counter, PDH_FMT_LARGE, ct.byref(size), ct.byref(count))
        check(pdh.PdhGetFormattedCounterArrayW(*args, None), PDH_MORE_DATA)
        buffer = ct.create_string_buffer(size.value)
        check(pdh.PdhGetFormattedCounterArrayW(*args, buffer))
        items = (CounterItem * count.value).from_buffer(buffer)
        return [
            (item.instance, item.counter.value)
            for item in items
            if item.counter.status in (0, 1) and item.instance
        ]
    finally:
        pdh.PdhCloseQuery(query)


def top_apps(rows):
    sizes, counts, names = Counter(), Counter(), {}
    for instance, size in rows:
        name = re.sub(r"#\d+$", "", instance).strip()
        key = name.casefold()
        if key in ("_total", "idle") or size < 0 or not re.fullmatch(r"[\w .()+-]{1,64}", name):
            continue
        sizes[key] += size
        counts[key] += 1
        names.setdefault(key, name)
    return [
        {"name": names[key], "count": counts[key], "mib": round(size / MIB)}
        for key, size in sizes.most_common(5)
        if size >= MIB
    ]


def profile(memory):
    return {
        "total_mib": round(memory.total / MIB),
        "available_mib": round(memory.available / MIB),
        "apps": top_apps(private_working_sets()),
    }
