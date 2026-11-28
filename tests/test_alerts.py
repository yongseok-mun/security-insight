import datetime as dt
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import alerts  # noqa: E402

NOW = dt.datetime(2026, 11, 28, 9, 0, tzinfo=dt.timezone.utc)  # 2026-11-28 18:00 KST, outside briefing windows


def kev_row(due='2026-12-15', ransomware='Unknown'):
    return {'vendorProject': 'Acme', 'product': 'Gateway', 'vulnerabilityName': 'Acme Gateway RCE',
            'dateAdded': '2026-11-20', 'dueDate': due, 'knownRansomwareCampaignUse': ransomware}


class AlertsTest(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        patcher = mock.patch.multiple(alerts, ROOT=self.dir, STATE=self.dir / '.feed-cache' / 'alerts-state.json')
        patcher.start()
        self.addCleanup(patcher.stop)
        self.posts = []
        post = mock.patch.object(alerts, 'post', side_effect=lambda url, payload: self.posts.append(payload) or True)
        post.start()
        self.addCleanup(post.stop)

    def write(self, catalog, blocked=(), cves=(), history=()):
        snapshot = {'updatedAt': NOW.isoformat(), 'sources': {'CISA KEV': {'state': 'ok'}},
                    'collection': {'blockedSources': list(blocked)}, 'cves': list(cves), 'history': list(history)}
        (self.dir / 'data.json').write_text(json.dumps(snapshot))
        (self.dir / 'kev-catalog.json').write_text(json.dumps(catalog))

    def run_alerts(self, **env):
        return alerts.run({'TEAMS_WEBHOOK_URL': 'https://example.invalid/hook', **env}, now=NOW)

    def kinds(self, pending):
        return sorted(event['kind'] for event in pending)

    def test_first_run_is_quiet_then_new_listing_alerts_once(self):
        self.write({'CVE-2026-0001': kev_row()})
        self.assertEqual(self.run_alerts()[0], [])
        self.write({'CVE-2026-0001': kev_row(), 'CVE-2026-0002': kev_row()})
        pending, delivered = self.run_alerts()
        self.assertEqual(([e['id'] for e in pending], delivered), (['CVE-2026-0002'], True))
        self.assertEqual(self.run_alerts()[0], [])  # deduplicated
        self.assertEqual(len(self.posts), 1)

    def test_ransomware_transition_and_due_change(self):
        self.write({'CVE-2026-0001': kev_row()})
        self.run_alerts()
        self.write({'CVE-2026-0001': kev_row(due='2026-12-20', ransomware='Known')})
        self.assertEqual(self.kinds(self.run_alerts()[0]), ['kev-due-changed', 'kev-ransomware'])

    def test_due_reminder_at_d3(self):
        self.write({'CVE-2026-0001': kev_row(due='2026-12-01')})
        self.assertEqual(self.run_alerts()[0], [])  # first run only records the baseline
        pending, _ = self.run_alerts()
        self.assertEqual([(e['kind'], e['days']) for e in pending], [('kev-due', 3)])

    def test_failed_send_keeps_baseline_and_retries(self):
        self.write({'CVE-2026-0001': kev_row()})
        self.run_alerts()
        self.write({'CVE-2026-0001': kev_row(), 'CVE-2026-0002': kev_row()})
        with mock.patch.object(alerts, 'post', side_effect=OSError('down')):
            self.assertEqual(self.run_alerts()[1], False)
        pending, delivered = self.run_alerts()
        self.assertEqual(([e['id'] for e in pending], delivered), (['CVE-2026-0002'], True))

    def test_health_degraded_and_recovered_once(self):
        self.write({}, blocked=['NVD'])
        self.assertEqual(self.kinds(self.run_alerts()[0]), ['health-degraded'])
        self.assertEqual(self.run_alerts()[0], [])
        self.write({})
        self.assertEqual(self.kinds(self.run_alerts()[0]), ['health-recovered'])

    def test_watched_products_match_without_leaking_terms(self):
        cves = [{'id': 'CVE-2026-0003', 'product': 'Fortinet FortiOS', 'title': 'FortiOS bug'},
                {'id': 'CVE-2026-0004', 'product': 'Other', 'title': 'Other bug'}]
        history = [{'id': 'CVE-2026-0003', 'type': 'published', 'at': '2026-11-27'},
                   {'id': 'CVE-2026-0004', 'type': 'published', 'at': '2026-11-27'}]
        self.write({}, cves=cves, history=history)
        with mock.patch('builtins.print') as printed:
            pending, _ = self.run_alerts(WATCH_PRODUCTS='fortinet\nexchange')
        self.assertEqual([e['id'] for e in pending], ['CVE-2026-0003'])
        logged = ' '.join(str(call) for call in printed.call_args_list).lower()
        self.assertNotIn('fortinet', logged)
        self.assertNotIn('cve-2026-0003', logged)
        state = (self.dir / '.feed-cache' / 'alerts-state.json').read_text().lower()
        self.assertNotIn('fortinet', state)
        self.assertNotIn('cve-2026-0003', state)

    def test_dry_run_without_url_sends_nothing_and_advances_baseline(self):
        self.write({'CVE-2026-0001': kev_row()})
        alerts.run({}, now=NOW)
        self.write({'CVE-2026-0001': kev_row(), 'CVE-2026-0002': kev_row()})
        pending, delivered = alerts.run({}, now=NOW)
        self.assertEqual((len(pending), delivered, self.posts), (1, False, []))
        self.assertEqual(self.run_alerts()[0], [])  # setting the URL later does not replay old changes

    def test_briefing_once_per_window(self):
        cves = [{'id': 'CVE-2026-0005', 'kev': True, 'kevDate': '2026-11-28', 'kevDue': '2026-12-01', 'cvss': 9.8,
                 'product': 'Acme Gateway', 'title': 'Acme RCE'}]
        self.write({}, cves=cves)
        morning = dt.datetime(2026, 11, 28, 23, 17, tzinfo=dt.timezone.utc)  # 11/29 08:17 KST
        env = {'TEAMS_WEBHOOK_URL': 'https://example.invalid/hook', 'DASHBOARD_URL': 'https://example.invalid/si'}
        alerts.run(env, now=morning)
        alerts.run(env, now=morning + dt.timedelta(hours=2))  # 10:17 KST, same window
        briefings = [post for post in self.posts if '보안 브리핑' in json.dumps(post, ensure_ascii=False)]
        self.assertEqual(len(briefings), 1)
        text = json.dumps(briefings[0], ensure_ascii=False)
        self.assertIn('[보안 브리핑] 11/29(일) 오전', text)
        self.assertIn('CISA D-2', text)
        self.assertIn('?cve=CVE-2026-0005', text)
        alerts.run(env, now=morning + dt.timedelta(hours=5))  # 13:17 KST, afternoon
        self.assertEqual(sum('보안 브리핑' in json.dumps(post, ensure_ascii=False) for post in self.posts), 2)

    def test_no_briefing_outside_windows(self):
        self.assertIsNone(alerts.briefing({'cves': []}, dt.datetime(2026, 11, 28, 21, 17, tzinfo=dt.timezone.utc)))  # 06:17 KST

    def test_patch_days(self):
        self.assertEqual(alerts.patch_days(dt.date(2026, 11, 29)), [(dt.date(2026, 12, 8), 'Microsoft 패치 화요일'),
                                                                    (dt.date(2026, 12, 8), 'SAP Security Patch Day')])
        self.assertIn((dt.date(2027, 1, 19), 'Oracle CPU'), alerts.patch_days(dt.date(2027, 1, 10)))


if __name__ == '__main__':
    unittest.main()
