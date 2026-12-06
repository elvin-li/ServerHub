"""Host metrics history (ring buffer on disk) — SSD-friendly batched writes."""
from __future__ import annotations

import json
import os
import re
import shutil
import threading
import time

from hub import secure_io
from hub.paths import DATA_DIR
from hub.util import safe_json_loads, sh, tail_file_lines
from hub import _safe

_CONTROL_FLOW = (KeyboardInterrupt, SystemExit)
_INF = float("inf")
#: ``str(n)`` cannot reach the digit cap for |n| below this.
_SMALL_INT = 10**15


_isinst = _safe.safe_isinstance


METRICS_FILE = DATA_DIR / "metrics.jsonl"
# ~48h at 90s interval ≈ 1920 points; keep headroom
MAX_POINTS = 2880
# Rewrite only once we have grown this far past the cap. A 50% slack (~370 KB
# extra) cuts full-file SSD rewrites 5x (~every 5 days at a 300s interval).
_TRIM_SLACK = 1440
_lock = threading.Lock()
_thread: threading.Thread | None = None
_stop = threading.Event()
_last_trim = 0.0
_TRIM_INTERVAL = 3600.0  # full rewrite at most hourly — SSD-friendly
_ncpu_cache: dict = {"t": 0.0, "n": None}
_NCPU_TTL = 600.0
# In-memory batch: fewer small-write/metadata cycles on SSD. history() merges
# _write_buf and stop_sampler() flushes on shutdown, so 30 min batching has no
# visibility gap while cutting journal writes 6x.
_write_buf: list[str] = []
_buf_rows: list[dict] = []
_last_flush = 0.0
_ORIG_TAIL_FILE_LINES = tail_file_lines
_history_file_cache: tuple[tuple[str, int, int, int], list[dict]] | None = None
_FLUSH_EVERY_N = 12         # flush every N samples (~18-60 min)
_FLUSH_MAX_AGE = 1800.0     # or at least every 30 min
_ROLLUP_INTERVAL = 1800.0   # batch 5m rollups every 30 min (6 windows/write)


def _ncpu() -> int:
    now = time.time()
    cached = _ncpu_cache["n"]
    if cached is not None and now - _ncpu_cache["t"] < _NCPU_TTL:
        try:
            n = int(cached)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            # Malformed planted ``n: .inf`` would otherwise raise
            # OverflowError on ``int(inf)``; BaseException because ``int()``
            # of a malformed subclass dispatches into its own
            # ``__int__``/``__index__`` bomb.
            n = 0
        if n > 0:
            return n
    from hub import macos_sysctl

    n = macos_sysctl.sysctl_int("hw.ncpu", timeout=2, sh=sh)
    try:
        n = int(n) if n is not None else 1
    except _CONTROL_FLOW:
        raise
    except BaseException:
        n = 1
    if n <= 0:
        n = 1
    _ncpu_cache.update(t=now, n=n)
    return n


def _plain_dict(value) -> dict | None:
    return _safe.plain_dict(value, mode="copy")


def _sensors_snapshot() -> dict | None:
    """Reuse a warm full sample, otherwise a light one — never spawn ``top``.

    ``collect_sensors()`` on a cold cache measured 0.85–1.6s here, almost all
    of it ``top -l 1``.  The sampler runs with nobody looking; a jsonl point
    only needs load, pressure, and Mach CPU ticks.
    """
    try:
        from hub import sensors_svc
        # _plain_dict, not a bare isinstance: a malformed dict-subclass hit
        # whose .get()/__bool__ raised can otherwise pass the gate and kill
        # the tick in _sample() one call later.
        hit = _plain_dict(sensors_svc.peek_sensors())
        if hit is not None:
            return hit
        from hub.resource_mode import is_high
        if is_high():
            snap = sensors_svc.collect_sensors()
        else:
            # A history row never records the local-model badge, so skip
            # the process-table scan behind it.
            snap = sensors_svc.collect_light(include_model=False)
        # A malformed non-dict planted in the sensors cache can otherwise come
        # back verbatim, and _sample()'s snapshot.get() AttributeError killed
        # the tick — no jsonl row and no maybe_rollup() pass until the cache
        # expired.
        return _plain_dict(snap)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None


def _cpu_used_quick(sensors: dict | None = None) -> float | None:
    """Lightweight CPU used % without full top if sensors cache warm."""
    # _plain_dict on a caller-provided snapshot: a malformed dict-subclass
    # whose .get() raised escaped the numeric-only except below.
    s = _plain_dict(sensors) if sensors is not None else _sensors_snapshot()
    try:
        # isinstance, not truthiness: a malformed non-dict snapshot can
        # otherwise AttributeError .get() past the numeric-only except below.
        if _isinst(s, dict) and s.get("cpu_used_pct") is not None:
            return float(s["cpu_used_pct"])
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass
    try:
        load1 = os.getloadavg()[0]
        n = _ncpu()
        return round(min(100.0, load1 / n * 100), 1)
    except _CONTROL_FLOW:
        raise
    except BaseException:
        return None


def _sample() -> dict:
    load1, load5, load15 = os.getloadavg()
    du = shutil.disk_usage("/")
    mem_free = None
    ncpu = _ncpu()
    s = _sensors_snapshot()
    cpu_used = _cpu_used_quick(s)
    mem_used_pct = None
    gpu_util_pct = None
    load_pct = round(min(200.0, load1 / ncpu * 100), 1) if ncpu else None

    net_rx = net_tx = None
    sensors_hit = _isinst(s, dict) and bool(s)
    if sensors_hit:
        # isinstance, not ``or {}``: a malformed truthy non-dict ``network`` /
        # ``memory`` in the snapshot ("down", a list) can otherwise
        # AttributeError .get() here, killing the sampler tick — the jsonl row
        # was silently lost and maybe_rollup() was skipped with it.
        net = s.get("network")
        if not _isinst(net, dict):
            net = {}
        net_rx = net.get("rx_bps")
        net_tx = net.get("tx_bps")
        m = s.get("memory")
        if not _isinst(m, dict):
            m = {}
        if m.get("pressure_used_pct") is not None:
            mem_used_pct = m["pressure_used_pct"]
            mem_free = m.get("pressure_free_pct", mem_free)
        elif m.get("used_pct") is not None:
            mem_used_pct = m["used_pct"]
            mem_free = m.get("free_pct", mem_free)
        if s.get("cpu_used_pct") is not None:
            try:
                cpu_used = min(100.0, max(0.0, float(s["cpu_used_pct"])))
            except _CONTROL_FLOW:
                raise
            except BaseException:
                # Exception: a malformed float-subclass ``__float__`` bomb in
                # the snapshot is not one of the three conversion errors.
                pass
        gpu = s.get("gpu")
        if _isinst(gpu, dict):
            raw = gpu.get("util_pct")
            # Bool is an int; float(True) would store a fake 1.0% reading.
            if type(raw) is not bool and raw is not None:
                try:
                    v = float(raw)
                    if v == v and v not in (float("inf"), float("-inf")):
                        gpu_util_pct = round(min(100.0, max(0.0, v)), 1)
                except _CONTROL_FLOW:
                    raise
                except BaseException:
                    # Exception: a malformed float-subclass ``__float__`` bomb
                    # is not one of the three conversion errors.
                    pass

    if not sensors_hit or mem_free is None:
        from hub.macos_sysctl import memory_free_pct

        # In-process first; `memory_pressure` prints the same number.
        native_free = memory_free_pct()
        rc, out = 1, ""
        if native_free is not None:
            mem_free = native_free
        else:
            rc, out, _ = sh(["/usr/bin/memory_pressure", "-Q"], timeout=4)
        if rc == 0:
            for line in out.splitlines():
                if "free percentage" in line:
                    try:
                        mem_free = int(
                            line.rstrip("%").split(":")[-1].strip().rstrip("%")
                        )
                    except ValueError:
                        pass
        if mem_used_pct is None and mem_free is not None:
            mem_used_pct = 100 - mem_free

    return {
        "t": sample_ts(time.time()) or 0,
        "load1": round(load1, 2),
        "load5": round(load5, 2),
        "load15": round(load15, 2),
        "load_pct": load_pct,
        "ncpu": ncpu,
        "cpu_used_pct": cpu_used,
        "mem_free_pct": mem_free,
        "mem_used_pct": mem_used_pct,
        "disk_pct": round(du.used / du.total * 100, 1) if du.total else None,
        "disk_used_gb": round(du.used / 2**30, 1),
        "net_rx_bps": net_rx,
        "net_tx_bps": net_tx,
        "gpu_util_pct": gpu_util_pct,
    }


def _flush_buf_locked(force_trim: bool = False) -> None:
    """Caller must hold _lock."""
    global _last_flush, _last_trim, _write_buf, _buf_rows, _history_file_cache
    if not _write_buf:
        return
    METRICS_FILE.parent.mkdir(exist_ok=True)
    chunk = "".join(_write_buf)
    _write_buf = []
    _buf_rows = []
    _history_file_cache = None
    # file_lock as well as _lock: both panel processes sharing data/ run a
    # sampler, and a ring-buffer rewrite in one can otherwise swap away
    # samples the other had just appended to the pre-replace inode.
    with secure_io.file_lock(METRICS_FILE):
        # A stale FIFO occupying metrics.jsonl can otherwise park this append
        # forever — while holding _lock, so GET /api/metrics wedged behind it.
        secure_io.drop_leftover_nonfile(METRICS_FILE)
        try:
            secure_io.append_text(METRICS_FILE, chunk)
        except OSError:
            return
        _last_flush = time.time()
        now = time.time()
        if force_trim or now - _last_trim >= _TRIM_INTERVAL:
            _last_trim = now
            try:
                # errors="replace": a torn/binary write raised UnicodeDecodeError
                # past the OSError guard below, which disabled the ring-buffer
                # trim forever and let the file grow without bound.
                lines = tail_file_lines(
                    METRICS_FILE, MAX_POINTS + _TRIM_SLACK + 1, max_bytes=4 * 1024 * 1024
                )
                if len(lines) > MAX_POINTS + _TRIM_SLACK:
                    # Atomic ring-buffer rewrite: partial write_text left a short
                    # or empty history and the next sampler grew a second full copy.
                    payload = "\n".join(lines[-MAX_POINTS:]) + "\n"
                    secure_io.replace_bytes(
                        METRICS_FILE, payload.encode("utf-8"), fsync=False
                    )
            except OSError:
                pass


def flush_metrics() -> None:
    with _lock:
        _flush_buf_locked(force_trim=True)


def flush_pending() -> None:
    """Flush buffered samples to disk without forcing a trim pass.

    Used by the rollup (hub/metrics_rollup.py) right before it reads the file
    tail, so a just-completed 5-minute window is fully on disk.  Deliberately
    not flush_metrics(): forcing the trim would re-read the whole file every
    5 minutes, defeating the hourly _TRIM_INTERVAL gate above.
    """
    with _lock:
        _flush_buf_locked()




_utf8_text = _safe.as_text


_jsonable = _safe.jsonable


def sample_ts(raw) -> int | None:
    """Finite epoch seconds from a sample's ``t``, or None."""
    if type(raw) is bool or raw is None:
        return None
    if _isinst(raw, str):
        text = raw.strip()
        if not text:
            return None
        try:
            raw = int(text)
        except ValueError:
            try:
                raw = float(text)
            except ValueError:
                return None
    if not _isinst(raw, (int, float)):
        return None
    # Base coercion first: ``float(raw)`` / ``int(raw)`` dispatch into a
    # subclass ``__float__`` / ``__int__`` / ``__trunc__``, whose modules5
    # bomb is none of the errors caught below and can otherwise escape.
    if type(raw) not in (int, float):
        try:
            raw = int.__index__(raw) if _isinst(raw, int) else float.__float__(raw)
        except _CONTROL_FLOW:
            raise
        except BaseException:
            return None
    # A malformed value 400-digit ``t`` (or ``?since=`` of the same) can
    # otherwise OverflowError ``float(raw)`` / ``time.time() - since`` on the
    # range path.
    try:
        as_float = float(raw)
    except OverflowError:
        return None
    if as_float != as_float or as_float in (float("inf"), float("-inf")):
        return None
    try:
        return int(raw)
    except (OverflowError, ValueError):
        return None


def record_sample(sample: dict | None = None, *, immediate: bool = False) -> dict:
    """Record one sample. Batched to disk unless immediate=True."""
    global _last_sample
    if sample is not None:
        # _plain_dict: a caller-provided dict-subclass whose __bool__ raised
        # can otherwise blow up the ``sample or`` truthiness below and lose
        # the row.
        sample = _plain_dict(sample)
    s = _jsonable(sample or _sample())
    if not _isinst(s, dict):
        s = {"t": sample_ts(time.time()) or 0}
    _last_sample = s
    try:
        line = json.dumps(s, ensure_ascii=False, allow_nan=False) + "\n"
    except (TypeError, ValueError, OverflowError, RecursionError):
        # RecursionError: malformed nested sample after _jsonable is not
        # ValueError; the sampler thread can otherwise die before the flush.
        line = '{"t":0}\n'
    with _lock:
        _write_buf.append(line)
        _buf_rows.append(dict(s))
        now = time.time()
        should = (
            immediate
            or len(_write_buf) >= _FLUSH_EVERY_N
            or (now - _last_flush) >= _FLUSH_MAX_AGE
        )
        if should:
            _flush_buf_locked()
    return s


_last_sample: dict | None = None


def latest_sample() -> dict | None:
    """O(1) last sample for alert thresholds (no full file read)."""
    global _last_sample
    if _last_sample is not None:
        return _last_sample
    # cold start: tail last line only
    try:
        if METRICS_FILE.exists():
            # tail_file_lines, not a bare open(): a stale FIFO occupying
            # metrics.jsonl can otherwise park the open forever (alert
            # thresholds call this on the request path). It raises OSError
            # instead, which the guard below already absorbs.
            lines = [
                ln for ln in tail_file_lines(METRICS_FILE, 64, max_bytes=4096)
                if ln.strip()
            ]
            if lines:
                parsed = safe_json_loads(lines[-1], loads=json.loads)
                if _isinst(parsed, dict):
                    _last_sample = _jsonable(parsed)
                    return _last_sample
    except (OSError, ValueError, RecursionError):
        # RecursionError: deeply-nested metrics.jsonl is not ValueError.
        pass
    return None


#: A row whose first key is an integer ``t`` (what the sampler writes).
_T_PREFIX_RE = re.compile(r'\{\s*"t"\s*:\s*(\d{9,10})\s*[,}]')


def _row_older_than(line: str, cutoff: int) -> bool:
    """True when *line* is certainly a row the window drops, without parsing it.

    Only a line that starts with an integer ``t`` below *cutoff*, holds no
    other ``"t"`` token (a duplicate key would override it in ``json.loads``)
    and no backslash escape (``"\\u0074"`` is the same key) qualifies.  Such
    a row fails the ``t >= cutoff`` test whether or not the rest of the line
    parses, so skipping it changes nothing.  The file keeps 2880 rows, a
    one-hour window needs 40.
    """
    m = _T_PREFIX_RE.match(line)
    if m is None or int(m.group(1)) >= cutoff:
        return False
    return line.count('"t"') == 1 and "\\" not in line


def history(minutes: int = 60) -> list:
    global _history_file_cache
    now = sample_ts(time.time()) or 0
    try:
        span = int(minutes) * 60
    except _CONTROL_FLOW:
        raise
    except BaseException:
        span = 3600
    if span < 0:
        span = 3600
    cutoff = now - span
    out = []
    try:
        try:
            st = os.stat(METRICS_FILE)
        except OSError:
            st = None
        if st is not None:
            sig = (str(METRICS_FILE), st.st_mtime_ns, st.st_size, st.st_ino)
            cached = _history_file_cache
            if (
                tail_file_lines is _ORIG_TAIL_FILE_LINES
                and cached is not None
                and cached[0] == sig
            ):
                for row in cached[1]:
                    if row["t"] >= cutoff:
                        out.append(dict(row))
            else:
                all_clean: list[dict] = []
                can_cache = tail_file_lines is _ORIG_TAIL_FILE_LINES
                for line in tail_file_lines(
                    METRICS_FILE, MAX_POINTS, max_bytes=4 * 1024 * 1024
                ):
                    if not line.strip():
                        continue
                    if not can_cache and _row_older_than(line, cutoff):
                        continue
                    try:
                        o = safe_json_loads(line)
                    except (ValueError, RecursionError):
                        continue
                    t = sample_ts(o.get("t") if _isinst(o, dict) else None)
                    if t is None:
                        continue
                    if can_cache or t >= cutoff:
                        o = _jsonable(o) if _isinst(o, dict) else None
                        if not _isinst(o, dict):
                            continue
                        o["t"] = t
                        if can_cache:
                            all_clean.append(o)
                        if t >= cutoff:
                            out.append(dict(o) if can_cache else o)
                if can_cache:
                    _history_file_cache = (sig, all_clean)
    except OSError:
        pass
    with _lock:
        use_rows = len(_buf_rows) == len(_write_buf)
        buf_snap = list(_buf_rows) if use_rows else list(_write_buf)
    if use_rows:
        for row in buf_snap:
            t = sample_ts(row.get("t"))
            if t is not None and t >= cutoff:
                item = dict(row)
                item["t"] = t
                out.append(item)
    else:
        for line in buf_snap:
            try:
                o = safe_json_loads(line)
            except (ValueError, RecursionError):
                continue
            t = sample_ts(o.get("t") if _isinst(o, dict) else None)
            if t is not None and t >= cutoff:
                o = _jsonable(o) if _isinst(o, dict) else None
                if not _isinst(o, dict):
                    continue
                o["t"] = t
                out.append(o)
    return out


def _loop(interval: int = 90):
    from hub import worker_health
    worker_health.register("metrics-sampler", interval)
    tick = 0
    last_rollup = 0.0
    while not _stop.is_set():
        try:
            worker_health.beat("metrics-sampler")
            tick += 1
            # The first pass flushes rather than buffering, which is what
            # start_sampler can otherwise do on the caller's thread.
            record_sample(immediate=(tick == 1))
            # Batch 5m/1h rollups every _ROLLUP_INTERVAL (30 min) instead of
            # flushing every 5 minutes — cuts metrics + rollup + state writes
            # by 6x while clean shutdown still flushes and rolls up everything.
            now_mono = time.monotonic()
            if tick == 1 or (now_mono - last_rollup) >= _ROLLUP_INTERVAL:
                try:
                    from hub import metrics_rollup
                    metrics_rollup.maybe_rollup()
                    last_rollup = now_mono
                except _CONTROL_FLOW:
                    raise
                except BaseException:
                    pass
            try:
                from hub import apple_container
                apple_container.reap_idle_buildkit()
            except _CONTROL_FLOW:
                raise
            except BaseException:
                pass
        except _CONTROL_FLOW:
            raise
        except BaseException:
            pass
        _stop.wait(interval)
    # flush remaining and catch up rollups on stop
    try:
        flush_metrics()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass
    try:
        from hub import metrics_rollup
        metrics_rollup.maybe_rollup()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass


def start_sampler(interval: int = 90):
    global _thread
    if _thread and _thread.is_alive():
        return
    _stop.clear()
    # Deliberately not sampling here.  This runs inside the FastAPI lifespan, so
    # anything it waits for delays the moment uvicorn starts serving -- and a cold
    # _sample() measured 1257ms on this host, which is most of the window where a
    # restarted panel looks hung.  The sampler thread takes the first sample as
    # its own first iteration instead, so nothing is lost: _loop samples before
    # its first wait, and latest_sample() already falls back to tailing the
    # metrics file while _last_sample is still unset.
    from hub.worker_health import loop_interval
    _thread = threading.Thread(
        target=_loop, args=(loop_interval(interval),), daemon=True, name="metrics-sampler"
    )
    _thread.start()


def stop_sampler(timeout: float = 3.0) -> None:
    """Stop the sampler and flush buffered metrics during app shutdown."""
    global _thread
    _stop.set()
    # A deliberately stopped worker must not be reported as a dead one.
    from hub import worker_health
    worker_health.unregister("metrics-sampler")
    thread = _thread
    if thread and thread.is_alive() and thread is not threading.current_thread():
        thread.join(timeout=timeout)
    _thread = None
    try:
        flush_metrics()
    except _CONTROL_FLOW:
        raise
    except BaseException:
        pass
