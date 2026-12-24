"""Which asset filenames name a product (#13). Pure function, no database."""
import pytest

from app.assetnames import looks_like_product_name

REJECT = [
    # Next.js / bundler chunk hashes
    ("170-ef06c888078a1db6", "https://x.example/_next/static/chunks/170-ef06c888078a1db6.js"),
    ("0boy20s5hzvfo", "https://x.example/_next/static/chunks/0boy20s5hzvfo.js"),
    ("2143cc0a9500c62a", "https://x.example/_next/static/css/2143cc0a9500c62a.css"),
    ("328.bundle.9bac7129", "https://x.example/static/js/328.bundle.9bac7129.js"),
    ("225.c6e2bf90873ad4c2", None),
    # md5 cache names
    ("04c7232fabfab48ce4c6922ef8050006", "https://x.example/wp-content/litespeed/js/x.js"),
    # numbers
    ("20540293", "https://x.example/hs/scriptloader/20540293.js"),
    ("148356856067642124", None), ("2020", None), ("1.2.3", None),
    # video / resource IDs
    ("0GpiFTM8ltg", "https://www.youtube.com/embed/0GpiFTM8ltg"),
    ("35gDFrM7UGK", "https://static.example/rsrc.php/v3/35gDFrM7UGK.js"),
    ("3nQDeR1kBPmQvuWABIjhhR", None),
    # script fragments, too short, placeholders
    ("'", None), (".concat(h,", None), ("a b", None), ("x", None), ("", None), (None, None),
    ("main", None), ("app.a1b2c3d4", None), ("vendor.bundle", None),
    ("1292210090-docos_binary_i18n", None),
    # an opaque path rejects even a plausible-looking name
    ("framework", "https://x.example/_next/static/chunks/framework.js"),
    ("webpack-runtime", "https://x.example/_next/static/chunks/webpack-runtime.js"),
    ("player", "https://www.youtube-nocookie.com/embed/player"),
    ("aBcDe1fGhIj", None),
]

KEEP = [
    ("jquery", "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.6.0/jquery.min.js"),
    ("bootstrap", "https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.min.js"),
    ("react-dom", None), ("font-awesome", None), ("swiper-bundle", None),
    ("lodash", None), ("moment-with-locales", None), ("html5shiv", None),
    ("socket.io", None), ("d3", None), ("chart.js", None),
    # a versioned CDN path names the product even under an opaque-looking path
    ("lodash", "https://cdn.example/npm/lodash@4.17.21/chunks/lodash.js"),
    ("widget", "https://cdn.example/npm/@acme/widget@1.2.3/chunks/widget.js"),
    ("i18nextHttpBackend", "https://cdn.example/npm/i18next-http-backend@2.0.0/i18nextHttpBackend.min.js"),
    ("i18nextBrowserLanguageDetector", None),
]


@pytest.mark.parametrize(("name", "url"), REJECT)
def test_rejects_names_that_are_not_products(name, url):
    assert not looks_like_product_name(name, url)


@pytest.mark.parametrize(("name", "url"), KEEP)
def test_keeps_real_library_names(name, url):
    assert looks_like_product_name(name, url)
