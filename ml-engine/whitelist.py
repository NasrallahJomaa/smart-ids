import hashlib
import json
import os
import requests

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WHITELIST_PATH = os.path.join(BASE_DIR, 'wp_core_whitelist.json')

DEFAULT_WP_VERSIONS = ['6.7.1', '6.6.2', '6.5.5']


def load_whitelist() -> dict:
    """Load cached WordPress core checksum whitelist."""
    if os.path.exists(WHITELIST_PATH):
        try:
            with open(WHITELIST_PATH, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def build_whitelist(versions=None) -> dict:
    """Fetch MD5 checksums from api.wordpress.org for given versions."""
    if versions is None:
        versions = DEFAULT_WP_VERSIONS

    whitelist = {}
    for version in versions:
        url = f"https://api.wordpress.org/core/checksums/1.0/?version={version}&locale=en_US"
        try:
            resp = requests.get(url, timeout=30)
            resp.raise_for_status()
            data = resp.json()
            checksums = data.get('checksums', {})
            for filepath, md5 in checksums.items():
                if filepath.endswith('.php'):
                    whitelist[md5] = {'version': version, 'file': filepath}
        except Exception as e:
            print(f"Warning: failed to fetch checksums for WP {version}: {e}")

    if whitelist:
        with open(WHITELIST_PATH, 'w', encoding='utf-8') as f:
            json.dump(whitelist, f)
        print(f"Whitelist built: {len(whitelist)} PHP files from {len(versions)} versions.")
    else:
        print("Warning: no checksums fetched. Check network connectivity.")

    return whitelist


def check_whitelist(content: str, whitelist: dict = None) -> dict:
    """Check if file content matches a known WP core signature."""
    if whitelist is None:
        whitelist = load_whitelist()
    content_hash = hashlib.md5(content.encode('utf-8')).hexdigest()
    if content_hash in whitelist:
        return {
            "matched": True,
            "version": whitelist[content_hash].get('version'),
            "file": whitelist[content_hash].get('file'),
        }
    return {"matched": False}
