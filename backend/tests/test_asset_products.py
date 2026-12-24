"""A file name is not a product unless something says so."""
from app.assetnames import is_asset_product

BASE = "https://www.acme.example"


def test_a_sites_own_files_are_not_products():
    for name, version, path in [
        ("accordion", "", "/js/accordion.js"),
        ("account", None, "/css/account.css"),
        ("5HWwhdAs", "", "/a/b/5HWwhdAs"),
        ("aaBoundingBox-eTj7Sqc5", "", "/static/aaBoundingBox-eTj7Sqc5.js"),
        ("accordion", "7.2", "/js/accordion.js?v=7.2"),
        ("accordion", "7.2", "/js/accordion.js"),
    ]:
        assert not is_asset_product(name, version, BASE + path), path


def test_known_libraries_and_versioned_paths_are():
    for name, version, path in [
        ("jquery", "", "/js/jquery.min.js"),
        ("chart.js", "", "/js/chart.js"),
        ("jquery.validate", "", "/js/jquery.validate.min.js"),
        ("widgetkit", "2.1.0", "/lib/widgetkit-2.1.0.min.js"),
        ("widgetkit", "2.1.0", "/widgetkit/2.1.0/all.js"),
    ]:
        assert is_asset_product(name, version, BASE + path), path
