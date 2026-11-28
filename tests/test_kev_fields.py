import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from collect import normalize  # noqa: E402


class KevFieldsTest(unittest.TestCase):
    def test_kev_due_date_and_ransomware_use(self):
        kev = {
            'CVE-2026-0001': {'dateAdded': '2026-11-01', 'dueDate': '2026-11-22',
                              'knownRansomwareCampaignUse': 'Known', 'requiredAction': 'Apply updates.'},
            'CVE-2026-0002': {'dateAdded': '2026-11-02', 'dueDate': '2026-11-23',
                              'knownRansomwareCampaignUse': 'Unknown'},
        }
        known = normalize({'id': 'CVE-2026-0001'}, {}, kev, {}, [])
        unknown = normalize({'id': 'CVE-2026-0002'}, {}, kev, {}, [])
        absent = normalize({'id': 'CVE-2026-0003'}, {}, kev, {}, [])
        self.assertEqual((known['kevDue'], known['kevRansomware']), ('2026-11-22', True))
        self.assertEqual((unknown['kevDue'], unknown['kevRansomware']), ('2026-11-23', False))
        self.assertEqual((absent['kev'], absent['kevDue'], absent['kevRansomware']), (False, None, None))


if __name__ == '__main__':
    unittest.main()
