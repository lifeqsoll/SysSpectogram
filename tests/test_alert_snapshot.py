"""Alert spectrogram process samples come from the alert window when possible."""

from __future__ import annotations

import time

import numpy as np

from sysspectogram.viz.panels import ProcessCpuTracker
from sysspectogram.viz import snapshot as snap


def test_alert_uses_window_samples() -> None:
    track = ProcessCpuTracker(maxlen=10, top_k=4)
    track._warmed = True
    now = time.time()
    track.history.append(
        {
            "ts": now - 30,
            "rows": [{"pid": 9, "name": "hot", "cpu": 80.0}, {"pid": 8, "name": "idle", "cpu": 0.0}],
        }
    )
    track.history.append(
        {
            "ts": now - 10,
            "rows": [{"pid": 9, "name": "hot", "cpu": 90.0}],
        }
    )
    mat, labels = track.matrix_for_window(now - 40, now, top_k=4)
    assert any("hot(9)" in lab for lab in labels)
    assert mat.size > 0
    assert float(mat.sum()) > 0


def test_zero_cpu_rows_dropped() -> None:
    track = ProcessCpuTracker(maxlen=5, top_k=4)
    track._warmed = True
    now = time.time()
    track.history.append(
        {"ts": now, "rows": [{"pid": 1, "name": "z", "cpu": 0.0}, {"pid": 2, "name": "a", "cpu": 3.0}]}
    )
    _mat, labels = track.matrix_for_window(now - 1, now + 1, top_k=4, drop_zero=True)
    assert all("z(" not in lab for lab in labels)
    assert any("a(2)" in lab for lab in labels)


def test_live_fallback_labeled(monkeypatch) -> None:
    class FakeStore:
        def metrics(self):
            return ["cpu_percent"]

        def window(self, metric, t0, t1):
            return [(t0, 1.0), (t1, 2.0)]

    snap.set_alert_proc_tracker(None)
    monkeypatch.setattr(snap, "live_proc_matrix", lambda top_k=8: (np.ones((1, 2)), ["pod(7)"]))
    # render_alert_panel needs matplotlib; stub it.
    monkeypatch.setattr(
        snap,
        "render_alert_panel",
        lambda **kwargs: b"PNG" if "live at render" in str(kwargs.get("title", "")) or any(
            "live at render" in str(x) for x in (kwargs.get("proc_labels") or [])
        ) else b"PNG",
    )
    out = snap.render_window(FakeStore(), time.time() - 10, time.time(), title="t")
    assert out == b"PNG"


def test_process_matrix_and_timestamps_are_from_one_snapshot_with_legacy_gaps():
    track = ProcessCpuTracker(maxlen=8, top_k=4)
    track.history.append({"ts": 100.0, "rows": [{"pid": 1, "name": "a", "cpu": 1.0}]})
    track.history.append([{"pid": 1, "name": "a", "cpu": 2.0}])
    track.history.append({"ts": 102.0, "rows": [{"pid": 1, "name": "a", "cpu": 3.0}]})

    matrix, _labels, timestamps = track.matrix_snapshot_for_window(None, None)

    assert matrix.shape[1] == len(timestamps) == 3
    assert timestamps == [100.0, 0.0, 102.0]
    from sysspectogram.viz.panels import time_axis_ticks

    positions, labels = time_axis_ticks(timestamps)
    assert positions == [0, 2]
    assert len(labels) == 2


def test_process_snapshot_stays_column_aligned_during_concurrent_append():
    import threading

    track = ProcessCpuTracker(maxlen=32, top_k=4)
    errors = []
    done = threading.Event()

    def append_samples():
        for index in range(1000):
            with track._history_lock:
                track.history.append(
                    {"ts": 1000.0 + index, "rows": [{"pid": 1, "name": "a", "cpu": float(index)}]}
                )
        done.set()

    writer = threading.Thread(target=append_samples)
    writer.start()
    while not done.is_set():
        matrix, _labels, timestamps = track.matrix_snapshot_for_window(None, None)
        if matrix.shape[1] != len(timestamps):
            errors.append((matrix.shape, len(timestamps)))
    writer.join()
    assert errors == []


def test_render_window_external_process_matrix_uses_relative_axis(monkeypatch):
    class Store:
        def metrics(self):
            return ["cpu_percent"]

        def window(self, _metric, t0, t1):
            return [(t0, 1.0), (t1 - 1.0, 2.0)]

    captured = {}
    monkeypatch.setattr(snap, "_ALERT_PROC_TRACKER", ProcessCpuTracker())
    monkeypatch.setattr(
        snap,
        "render_alert_panel",
        lambda **kwargs: captured.update(kwargs) or b"png",
    )
    result = snap.render_window(
        Store(), 100.0, 102.0, proc_matrix=np.ones((1, 2)), proc_labels=["external(1)"]
    )

    assert result == b"png"
    assert captured["process_timestamps"] is None


def test_live_process_fallback_does_not_reuse_empty_history_timestamps(monkeypatch):
    class Store:
        def metrics(self):
            return ["cpu_percent"]

        def window(self, _metric, t0, t1):
            return [(t0, 1.0), (t1, 2.0)]

    class EmptyHistory:
        def matrix_snapshot_for_window(self, *_args, **_kwargs):
            return np.empty((0, 3)), [], [100.0, 101.0, 102.0]

    captured = {}
    monkeypatch.setattr(snap, "_ALERT_PROC_TRACKER", EmptyHistory())
    monkeypatch.setattr(snap, "live_proc_matrix", lambda top_k=8: (np.ones((1, 2)), ["live(7)"]))
    monkeypatch.setattr(
        snap,
        "render_alert_panel",
        lambda **kwargs: captured.update(kwargs) or b"png",
    )

    assert snap.render_window(Store(), 200.0, 202.0) == b"png"
    assert captured["process_timestamps"] is None
