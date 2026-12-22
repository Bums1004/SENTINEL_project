import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from zap_client import ZAPConnectionError
import zap_client


TARGET = 'http://127.0.0.1:3002/'
BEFORE = '''- node: ClientMap
  children:
  - node: old
    url: http://127.0.0.1:3002/old
'''
AFTER = BEFORE + '''  - node: 안내
    url: http://127.0.0.1:3002/#/guide
  - node: duplicate
    url: http://127.0.0.1:3002/#/guide
  - node: unrelated
    url: http://127.0.0.1:3003/#/guide
'''


class ClientSpiderSnapshotResultsTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.before = Path(directory) / 'before.yaml'
        self.after = Path(directory) / 'after.yaml'
        self.before.write_text(BEFORE, encoding='utf-8-sig')
        self.after.write_text(AFTER, encoding='utf-8')
        self.enterContext(patch.object(zap_client, '_get_session', side_effect=AssertionError('unexpected ZAP call')))

    def test_collects_only_new_same_origin_urls_with_fragments(self):
        result = zap_client.get_client_spider_results(self.before, self.after, TARGET)
        self.assertEqual(result, {'urls': [TARGET + '#/guide'], 'total_urls': 1})

    def test_unchanged_snapshot_returns_no_urls(self):
        result = zap_client.get_client_spider_results(self.before, self.before, TARGET)
        self.assertEqual(result, {'urls': [], 'total_urls': 0})

    def test_missing_snapshot_fails_instead_of_using_session_urls(self):
        with self.assertRaisesRegex(ZAPConnectionError, 'Client Map'):
            zap_client.get_client_spider_results(self.before, self.after.with_name('missing.yaml'), TARGET)

    def test_encoding_failure_is_not_replaced_with_empty_results(self):
        self.after.write_bytes(b'\xff\xfe\x00')
        with self.assertRaisesRegex(ZAPConnectionError, 'Client Map'):
            zap_client.get_client_spider_results(self.before, self.after, TARGET)


if __name__ == '__main__':
    unittest.main()
