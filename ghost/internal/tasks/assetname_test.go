package tasks

import "testing"

// Mirrors backend/tests/test_asset_names.py (#13).
func TestLooksLikeProductName(t *testing.T) {
	reject := []struct{ name, host, path string }{
		{"170-ef06c888078a1db6", "x.example", "/_next/static/chunks/170-ef06c888078a1db6.js"},
		{"0boy20s5hzvfo", "x.example", "/_next/static/chunks/0boy20s5hzvfo.js"},
		{"2143cc0a9500c62a", "x.example", "/_next/static/css/2143cc0a9500c62a.css"},
		{"328.bundle.9bac7129", "x.example", "/static/js/328.bundle.9bac7129.js"},
		{"04c7232fabfab48ce4c6922ef8050006", "x.example", "/wp-content/litespeed/js/x.js"},
		{"20540293", "x.example", "/hs/scriptloader/20540293.js"},
		{"2020", "", ""}, {"148356856067642124", "", ""},
		{"0GpiFTM8ltg", "www.youtube.com", "/embed/0GpiFTM8ltg"},
		{"35gDFrM7UGK", "static.example", "/rsrc.php/v3/35gDFrM7UGK.js"},
		{"3nQDeR1kBPmQvuWABIjhhR", "", ""},
		{"'", "", ""}, {"x", "", ""}, {"", "", ""}, {"a b", "", ""},
		{"main", "", ""}, {"app.a1b2c3d4", "", ""},
		{"1292210090-docos_binary_i18n", "", ""},
		{"aBcDe1fGhIj", "", ""},
		{"framework", "x.example", "/_next/static/chunks/framework.js"},
	}
	for _, c := range reject {
		if looksLikeProductName(c.name, c.host, c.path) {
			t.Errorf("%q (%s%s) accepted, want rejected", c.name, c.host, c.path)
		}
	}
	keep := []struct{ name, host, path string }{
		{"jquery", "cdnjs.cloudflare.com", "/ajax/libs/jquery/3.6.0/jquery.min.js"},
		{"bootstrap", "cdn.jsdelivr.net", "/npm/bootstrap@5.3.2/dist/js/bootstrap.min.js"},
		{"react-dom", "", ""}, {"font-awesome", "", ""}, {"swiper-bundle", "", ""},
		{"lodash", "", ""}, {"moment-with-locales", "", ""}, {"html5shiv", "", ""},
		{"lodash", "cdn.example", "/npm/lodash@4.17.21/chunks/lodash.js"},
		{"widget", "cdn.example", "/npm/@acme/widget@1.2.3/chunks/widget.js"},
		{"i18nextHttpBackend", "cdn.example", "/npm/i18next-http-backend@2.0.0/i18nextHttpBackend.min.js"},
		{"i18nextBrowserLanguageDetector", "", ""},
	}
	for _, c := range keep {
		if !looksLikeProductName(c.name, c.host, c.path) {
			t.Errorf("%q (%s%s) rejected, want kept", c.name, c.host, c.path)
		}
	}
}
