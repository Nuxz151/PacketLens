import sys
from pathlib import Path
import tempfile
import time
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import history_store


class HistoryTests(unittest.TestCase):
    def test_persistent_history(self):
        with tempfile.TemporaryDirectory() as folder:
            filename=Path(folder)/"data.sqlite3"
            first=history_store.HistoryStore(filename)
            first.add(1024,512,3,2,stamp=time.time())
            second=history_store.HistoryStore(filename)
            self.assertEqual(len(second.recent()),1)
            data=second.summary()
            self.assertEqual(data["count"],1)
            self.assertEqual(data["peak_rx"],1024)

    def test_old_history_is_pruned(self):
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"data.sqlite3"
            history=history_store.HistoryStore(path)
            history.add(4,5,0,0,stamp=time.time()-40*86400)
            history=history_store.HistoryStore(path)
            self.assertEqual(history.summary(hours=24)["count"],0)

    def test_quality_history_and_packet_loss_are_persistent(self):
        with tempfile.TemporaryDirectory() as folder:
            filename = Path(folder) / 'data.sqlite3'
            first = history_store.HistoryStore(filename)
            first.add_quality(21.5)
            first.add_quality(None)
            second = history_store.HistoryStore(filename)
            result = second.quality_summary()
            self.assertEqual(result['samples'], 2)
            self.assertEqual(result['loss_pct'], 50)
            self.assertEqual(result['average'], 21.5)
            self.assertEqual(sum(row[2] for row in second.quality_buckets()), 2)

    def test_connectivity_events_save_transitions(self):
        with tempfile.TemporaryDirectory() as folder:
            filename = Path(folder) / 'data.sqlite3'
            first = history_store.HistoryStore(filename)
            first.add_connectivity_event('offline')
            first.add_connectivity_event('online')
            first.add_connectivity_event('stopped')
            second = history_store.HistoryStore(filename)
            self.assertEqual([row[1] for row in second.connectivity_events()],
                             ['offline', 'online', 'stopped'])
            with self.assertRaises(ValueError):
                second.add_connectivity_event('invalid')
