"""Offline URL inventory from two ZAP Client Map YAML exports.

Use exports of the same context from an otherwise idle, isolated session.
A snapshot difference indicates newly represented URLs, not proof of which
process visited them. This module does not call ZAP or start a scan.
"""

from urllib.parse import urlsplit

import yaml


def _origin(url):
    if not isinstance(url, str) or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in url):
        return None
    try:
        parsed = urlsplit(url)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or "\\" in parsed.netloc
        ):
            return None
        port = parsed.port
        if port is None:
            port = 80 if parsed.scheme == "http" else 443
        return parsed.scheme, parsed.hostname, port
    except ValueError:
        return None


def _snapshot_urls(document):
    try:
        roots = yaml.safe_load(document)
    except (yaml.YAMLError, RecursionError):
        raise ValueError("Invalid Client Map YAML") from None

    if (
        not isinstance(roots, list)
        or len(roots) != 1
        or not isinstance(roots[0], dict)
        or roots[0].get("node") != "ClientMap"
    ):
        raise ValueError("Expected a ClientMap root node")

    stack = list(roots)
    seen_nodes = set()
    unique_urls = {}
    has_url_fields = False
    while stack:
        node = stack.pop()
        if not isinstance(node, dict) or id(node) in seen_nodes:
            raise ValueError("Invalid Client Map tree: expected distinct mapping nodes")
        seen_nodes.add(id(node))
        if "url" in node:
            has_url_fields = True
            url = node["url"]
            if _origin(url) is not None:
                unique_urls[url] = None
        children = node.get("children", [])
        if not isinstance(children, list):
            raise ValueError("Invalid Client Map tree: children must be a list")
        stack.extend(reversed(children))

    if len(seen_nodes) > 1 and not has_url_fields:
        raise ValueError("Client Map export lacks url fields; use the Import/Export Client Map YAML format")
    return unique_urls


def collect_client_map_inventory(snapshot_yaml, target_url):
    """Return every same-origin URL represented in one Client Map snapshot.

    Unlike the snapshot-difference function below, this includes URLs that
    were already present before the current scan. It therefore represents
    the current inventory, not URLs newly discovered by this scan.
    """
    target_origin = _origin(target_url)
    if target_origin is None:
        raise ValueError("Target must be an HTTP(S) URL without credentials")

    snapshot = _snapshot_urls(snapshot_yaml)
    urls = [url for url in snapshot if _origin(url) == target_origin]
    return {"urls": urls, "total_urls": len(urls)}


def collect_client_map_urls(before_yaml, after_yaml, target_url):
    """Return new same-origin URLs from explicit-URL YAML snapshots.

    Expects the Import/Export Client Map YAML format, not the native export
    that contains display labels and browser components in lieu of URLs.
    Preserves fragment routes, discovery order, and the existing JSON array format.
    """
    target_origin = _origin(target_url)
    if target_origin is None:
        raise ValueError("Target must be an HTTP(S) URL without credentials")

    before = _snapshot_urls(before_yaml)
    after = _snapshot_urls(after_yaml)
    urls = [url for url in after if url not in before and _origin(url) == target_origin]
    return {"urls": urls, "total_urls": len(urls)}
