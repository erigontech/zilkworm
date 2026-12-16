#!/usr/bin/env python3
"""A step that raises, including a locked database, ends no tracker thread: python3 -m unittest test_loops."""
import contextlib
import io
import os
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import eez  # noqa: E402
import eez_gnosis  # noqa: E402
import indexer  # noqa: E402
import loops  # noqa: E402


class Stop(Exception):
    pass


def drive(step, cycles):
    """Run the cycle for a fixed number of sleeps; returns the waits."""
    waits = []

    def sleep(s):
        waits.append(s)

    n = [0]

    def stop():
        n[0] += 1
        return n[0] > cycles
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        loops.forever("t", step, 1.0, sleep=sleep, stop=stop)
    return waits


class Forever(unittest.TestCase):
    def test_locked_step_is_retried_with_backoff_and_next_cycle_runs(self):
        calls = []

        def step():
            calls.append(1)
            if len(calls) < 3:
                raise sqlite3.OperationalError("database is locked")
        waits = drive(step, 4)
        self.assertEqual(len(calls), 4)
        self.assertEqual(waits[:2], [2.0, 4.0])
        self.assertEqual(waits[2], 1.0)

    def test_backoff_is_capped(self):
        waits = drive(lambda: 1 / 0, 12)
        self.assertEqual(max(waits), loops.BACKOFF_MAX_S)

    def test_every_thread_class_uses_the_guarded_cycle(self):
        for mod in (eez, eez_gnosis, indexer):
            self.assertIs(mod.forever, loops.forever)


class Threads(unittest.TestCase):
    def run_thread_cycle(self, obj, name):
        """Replace the step with one that raises on its first call; the thread's next cycle must run."""
        import threading
        ran = threading.Event()
        n = [0]

        def step(*a):
            n[0] += 1
            if n[0] == 1:
                raise sqlite3.OperationalError("database is locked")
            ran.set()
        setattr(obj, name, step)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            obj.start()
            ok = ran.wait(10)
        return ok

    def test_eez_gnosis_thread_survives_a_locked_step(self):
        feed = eez_gnosis.Feed.__new__(eez_gnosis.Feed)
        feed.cfg = {"interval_s": 0.01}
        self.assertTrue(self.run_thread_cycle(feed, "step"))

    def test_eez_thread_survives_a_locked_step(self):
        rec = eez.Recorder.__new__(eez.Recorder)
        rec.cfg = {"interval_s": 0.01}
        self.assertTrue(self.run_thread_cycle(rec, "step"))

    def test_indexer_thread_survives_a_locked_tick(self):
        ix = indexer.Indexer.__new__(indexer.Indexer)
        ix.cfg = {"interval_s": 0.01}
        self.assertTrue(self.run_thread_cycle(ix, "tick"))


if __name__ == "__main__":
    unittest.main()
