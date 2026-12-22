import json
import unittest

from client_map_inventory import collect_client_map_urls


BASELINE = '''
- node: ClientMap
  children:
  - node: existing
    url: https://inventory.example.test/already-present
'''

AFTER = BASELINE + '''
  - node: branch
    children:
    - node: app route
      url: https://inventory.example.test/#/new
      visited: false
    - node: duplicate
      url: https://inventory.example.test/#/new
    - node: explicit default port
      url: https://inventory.example.test:443/static
    - node: other non-default port
      url: https://inventory.example.test:444/not-in-origin
    - node: different scheme
      url: http://inventory.example.test/not-in-origin
    - node: lookalike domain
      url: https://inventory.example.test.other.test/not-in-origin
    - node: credentials
      url: https://@inventory.example.test/not-in-origin
    - node: invalid port
      url: https://inventory.example.test:invalid/path
    - node: DOM component, not a map node
      components:
      - url: https://inventory.example.test/not-a-map-node
'''


class ClientMapInventoryTests(unittest.TestCase):
    def test_only_new_same_origin_urls_are_returned_as_a_json_array(self):
        result = collect_client_map_urls(BASELINE, AFTER, "https://inventory.example.test/")
        self.assertEqual(json.loads(json.dumps(result)), {
            "urls": [
                "https://inventory.example.test/#/new",
                "https://inventory.example.test:443/static",
            ],
            "total_urls": 2,
        })

    def test_unchanged_map_does_not_count_old_session_urls(self):
        result = collect_client_map_urls(AFTER, AFTER, "https://inventory.example.test")
        self.assertEqual(result, {"urls": [], "total_urls": 0})

    def test_root_only_is_a_valid_empty_snapshot(self):
        empty = "- node: ClientMap\n"
        self.assertEqual(
            collect_client_map_urls(empty, empty, "https://inventory.example.test"),
            {"urls": [], "total_urls": 0},
        )

    def test_legacy_export_without_url_fields_is_rejected(self):
        native_format = '''
- node: ClientMap
  visited: false
  children:
  - node: https://inventory.example.test
    visited: false
'''
        with self.assertRaisesRegex(ValueError, "url"):
            collect_client_map_urls(native_format, AFTER, "https://inventory.example.test")

    def test_recursive_yaml_alias_is_rejected(self):
        recursive = "- &loop\n  node: ClientMap\n  children: [*loop]\n"
        with self.assertRaises(ValueError):
            collect_client_map_urls(recursive, AFTER, "https://inventory.example.test")

    def test_invalid_target_is_rejected(self):
        with self.assertRaises(ValueError):
            collect_client_map_urls(BASELINE, AFTER, "//inventory.example.test")


if __name__ == "__main__":
    unittest.main()
