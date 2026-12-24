"""Drupal's public theme_token is not an API key; a key beside it still is."""
import json

from app import assetscan

BODY = '{"a":"\u00e9","theme_token":"abcDEF123456789","api_key":"zzzQQQ987654321"}'


def _hit(needle, rule="generic.secrets.gitleaks.generic-api-key.generic-api-key"):
    data = BODY.encode()
    start = data.index(needle.encode())
    end = data.index(b'"', data.index(b':"', start) + 2) + 1
    raw = json.dumps({"results": [{"check_id": rule, "path": "p.html",
                                   "start": {"line": 1, "offset": start},
                                   "end": {"line": 1, "offset": end}}]})
    return assetscan.parse_opengrep(raw, "")[0]


def test_only_the_theme_token_match_is_dropped():
    assert assetscan.public_token_match(_hit("theme_token"), BODY)
    assert not assetscan.public_token_match(_hit("api_key"), BODY)
    assert not assetscan.public_token_match(_hit("theme_token", "other-rule"), BODY)
