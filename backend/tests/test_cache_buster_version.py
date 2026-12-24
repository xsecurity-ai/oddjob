"""A CMS's `?v=` cache-buster is not a library's version (#53)."""
from types import SimpleNamespace

from app.routers.scans import _cache_busters


def _asset(url, name, version):
    return (SimpleNamespace(name=name, version=version),
            SimpleNamespace(url=url, host=url.split("/")[2]))


def test_a_version_shared_by_unrelated_files_is_dropped():
    a = _asset("https://www.acme.example/v/jquery.prettyPhoto.js?v=11.4.14",
               "jquery.prettyPhoto", "11.4.14")
    b = _asset("https://www.acme.example/v/drupal.js?v=11.4.14", "drupal", "11.4.14")
    assert _cache_busters([a, b]) == {a[1].url, b[1].url}


def test_one_library_or_a_version_in_the_path_is_kept():
    js = _asset("https://www.acme.example/bootstrap.min.js?v=5.3.2", "bootstrap", "5.3.2")
    css = _asset("https://www.acme.example/bootstrap.css?v=5.3.2", "bootstrap", "5.3.2")
    path = _asset("https://www.acme.example/d3-5.3.2.js?v=5.3.2", "d3", "5.3.2")
    assert _cache_busters([js, css, path]) == set()


def test_dot_qualified_names_are_different_libraries():
    a = _asset("https://www.acme.example/jquery.validate.min.js?v=9.9", "jquery.validate", "9.9")
    b = _asset("https://www.acme.example/jquery.prettyPhoto.js?v=9.9", "jquery.prettyPhoto", "9.9")
    assert len(_cache_busters([a, b])) == 2


def test_the_server_address_is_not_a_path():
    a = _asset("https://192.0.2.10/alpha.js?v=2.1", "alpha", "2.1")
    b = _asset("https://192.0.2.10/beta.js?v=2.1", "beta", "2.1")
    assert len(_cache_busters([a, b])) == 2
