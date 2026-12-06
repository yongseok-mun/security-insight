import datetime as dt
import unittest

from briefing_refresh import qualifies, preflight


def kst(hour, minute, *, day=6):
    return dt.datetime(2026, 12, day, hour, minute, tzinfo=dt.timezone(dt.timedelta(hours=9)))


def snapshot(stamp, *, blocked=None):
    return {
        "updatedAt": stamp,
        "collection": {
            "state": "degraded" if blocked else "complete",
            "blockedSources": blocked or [],
        },
    }


class MorningFallbackTests(unittest.TestCase):
    def test_exact_cutoff_accepts_utc_timestamp_from_kst_morning(self):
        self.assertTrue(qualifies(snapshot("2026-12-05T21:17:00Z"), kst(7, 35)))

    def test_before_cutoff_needs_refresh(self):
        load = lambda: snapshot("2026-12-05T21:16:59Z")
        self.assertTrue(preflight(load, kst(7, 35), attempt=1)[0])

    def test_yesterday_snapshot_needs_refresh(self):
        self.assertFalse(qualifies(snapshot("2026-12-05T07:55:00+09:00"), kst(7, 35)))

    def test_complete_fresh_snapshot_skips(self):
        load = lambda: snapshot("2026-12-06T07:19:00+09:00")
        self.assertFalse(preflight(load, kst(7, 35), attempt=1)[0])

    def test_degraded_fresh_snapshot_is_not_qualifying(self):
        data = snapshot("2026-12-06T07:19:00+09:00", blocked=["FIRST EPSS"])
        self.assertFalse(qualifies(data, kst(7, 35)))
        self.assertTrue(preflight(lambda: data, kst(7, 35), attempt=1)[0])

    def test_uncertain_snapshot_fails_closed(self):
        def unavailable():
            raise TimeoutError()
        for load in (unavailable, lambda: {}, lambda: snapshot("2026-12-06T07:35:01+09:00")):
            with self.subTest(load=load):
                self.assertFalse(preflight(load, kst(7, 35), attempt=1)[0])

    def test_delayed_run_and_rerun_do_not_fetch(self):
        def unexpected_fetch():
            self.fail("The fallback must not fetch outside its window or on reruns")
        for now, attempt in ((kst(7, 34), 1), (kst(8, 0), 1), (kst(7, 35), 2)):
            with self.subTest(now=now, attempt=attempt):
                self.assertFalse(preflight(unexpected_fetch, now, attempt=attempt)[0])


if __name__ == "__main__":
    unittest.main()
