import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from collect import classify_impact  # noqa: E402


def cna(vendor, product, **extra):
    return {'cna': {'affected': [{'vendor': vendor, 'product': product}]}, **extra}


class ClassifyImpactTest(unittest.TestCase):
    def area(self, item):
        return classify_impact(item)['primary']

    def test_named_products(self):
        cases = {
            ('TRENDnet', 'TEW-751DR'): 'appliance',
            ('D-Link', 'DIR-X1860'): 'appliance',
            ('n/a', 'Open5GS'): 'network-service',
            ('OpenAirInterface', 'oai-cn5g-amf'): 'network-service',
            ('Danfoss', 'AK-SM800A'): 'industrial',
            ('libical', 'libical'): 'library-runtime',
            ('Umbraco', 'Umbraco CMS'): 'web-app',
            ('winfsp', 'winfsp'): 'kernel',
            ('guimatheus92', 'mcp-video-analyzer'): 'development',
        }
        for (vendor, product), expected in cases.items():
            with self.subTest(product=product):
                self.assertEqual(self.area(cna(vendor, product)), expected)

    def test_lib_prefix_does_not_catch_library_or_libreoffice(self):
        self.assertEqual(self.area(cna('Acme', 'Library Manager')), 'unclassified')
        self.assertEqual(self.area(cna('The Document Foundation', 'LibreOffice')), 'endpoint')

    def test_wordpress_plugin_from_description(self):
        item = cna('Unknown', 'Popup Builder', title='Popup Builder stored XSS',
                   descriptionEn='The Popup Builder WordPress plugin through 4.4.6 does not sanitise input.')
        result = classify_impact(item)
        self.assertEqual(result['primary'], 'web-app')
        self.assertEqual(result['evidence'], {'web-app': 'description'})

    def test_product_name_wins_over_description(self):
        item = cna('GitLab', 'GitLab', descriptionEn='A WordPress plugin is mentioned here.')
        self.assertEqual(classify_impact(item)['evidence'], {'development': 'cna'})

    def test_unknown_product_stays_unclassified(self):
        self.assertEqual(self.area(cna('hyperspy', 'HyperSpy', descriptionEn='Insecure deserialization.')), 'unclassified')


if __name__ == '__main__':
    unittest.main()
