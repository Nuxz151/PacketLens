"""Persistent, bounded local traffic history using the Python SQLite library."""

import os
from pathlib import Path
import sqlite3
import time


def default_path():
    root = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state"))
    return root / "packetlens" / "history.sqlite3"


class HistoryStore:
    def __init__(self, filename=None):
        self.path = Path(filename) if filename is not None else default_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS measurements ("
                "time REAL NOT NULL, rx REAL NOT NULL, tx REAL NOT NULL, "
                "tcp INTEGER NOT NULL, udp INTEGER NOT NULL)"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS measurements_time ON measurements(time)")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS quality_samples ("
                "time REAL NOT NULL, latency_ms REAL, success INTEGER NOT NULL)"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS quality_time ON quality_samples(time)")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS connectivity_events ("
                "time REAL NOT NULL, state TEXT NOT NULL)"
            )
            conn.execute("CREATE INDEX IF NOT EXISTS connectivity_time ON connectivity_events(time)")
            conn.execute("DELETE FROM measurements WHERE time < ?", (time.time() - 30 * 86400,))
            conn.execute("DELETE FROM quality_samples WHERE time < ?", (time.time() - 30 * 86400,))
            conn.execute("DELETE FROM connectivity_events WHERE time < ?", (time.time() - 30 * 86400,))

    def _connect(self):
        return sqlite3.connect(self.path, timeout=1)

    def add(self, rx, tx, tcp, udp, stamp=None):
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO measurements (time,rx,tx,tcp,udp) VALUES (?,?,?,?,?)",
                (time.time() if stamp is None else stamp, float(rx), float(tx), int(tcp), int(udp)),
            )

    def recent(self, hours=24, limit=720):
        since = time.time() - hours * 3600
        with self._connect() as conn:
            return conn.execute(
                "SELECT time,rx,tx,tcp,udp FROM measurements WHERE time>=? "
                "ORDER BY time DESC LIMIT ?", (since, limit),
            ).fetchall()

    def summary(self, hours=24):
        since = time.time() - hours * 3600
        with self._connect() as conn:
            count, down, up, peak_rx, peak_tx = conn.execute(
                "SELECT COUNT(*),AVG(rx),AVG(tx),MAX(rx),MAX(tx) "
                "FROM measurements WHERE time>=?", (since,),
            ).fetchone()
        return dict(count=count, avg_rx=down or 0, avg_tx=up or 0,
                    peak_rx=peak_rx or 0, peak_tx=peak_tx or 0)

    def add_quality(self, latency_ms, stamp=None):
        if latency_ms is not None and not 0 <= float(latency_ms) < 1_000_000:
            raise ValueError('Invalid latency measurement')
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO quality_samples(time,latency_ms,success) VALUES(?,?,?)",
                (time.time() if stamp is None else stamp, latency_ms,
                 0 if latency_ms is None else 1),
            )

    def quality_summary(self, hours=24):
        with self._connect() as conn:
            count, ok, average, maximum = conn.execute(
                "SELECT COUNT(*),SUM(success),AVG(latency_ms),MAX(latency_ms) "
                "FROM quality_samples WHERE time >= ?",
                (time.time() - hours * 3600,),
            ).fetchone()
        return dict(samples=count or 0, successes=ok or 0,
                    average=average or 0.0, peak=maximum or 0.0,
                    loss_pct=100 * ((count or 0) - (ok or 0)) / count if count else 0)

    def quality_buckets(self, hours=24, points=336):
        """Time-bucketed history to draw days without loading all samples."""
        step = max(60, int(hours * 3600 / max(1, points)))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT CAST(time / ? AS INTEGER) AS bucket, AVG(latency_ms), "
                "COUNT(*), SUM(success) FROM quality_samples WHERE time >= ? "
                "GROUP BY bucket ORDER BY bucket",
                (step, time.time() - hours * 3600),
            ).fetchall()
        return [(bucket * step, avg_ms, total, successes or 0)
                for bucket, avg_ms, total, successes in rows]

    def add_connectivity_event(self, state, stamp=None):
        if state not in ('online', 'offline', 'stopped'):
            raise ValueError('Invalid connectivity event')
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO connectivity_events(time,state) VALUES(?,?)",
                (time.time() if stamp is None else stamp, state),
            )

    def connectivity_events(self, hours=168, limit=200):
        with self._connect() as conn:
            result = conn.execute(
                "SELECT time,state FROM connectivity_events WHERE time >= ? "
                "ORDER BY time DESC LIMIT ?",
                (time.time() - hours * 3600, limit),
            ).fetchall()
        return list(reversed(result))
