package tasks

import "strings"

// Structural guards on a titus secret match, applied before it becomes
// a hit. A regex says a value has the SHAPE of a credential; these say
// whether that shape was found where a credential would actually be.
// Most of the un-triaged false positives on a web engagement are not
// wrong detectors -- they are the right detector firing on challenge
// pages and on slices cut out of longer base64 blobs. (issues #438,
// #439, #440)

// vendorPrefixes maps a titus rule whose pattern is case-insensitive
// ((?xi)) but whose vendor prefix is a fixed case, to that exact
// prefix. A case-insensitive rule matches "sbp_", "SBP_" and "Sbp_"
// alike, yet only one spelling is a real key of that vendor; the
// others are coincidental base64 that happens to start the right way.
// A match whose value does not carry the exact-case prefix is dropped.
//
// Keep this in step with app/importers/crawl.py's _VENDOR_PREFIX, the
// server-side mirror. (issue #439)
var vendorPrefixes = map[string]string{
	"kingfisher.alibabacloud.1": "LTAI", // Alibaba AccessKey ID
	"kingfisher.supabase.1":     "sbp_", // Supabase management token
	"kingfisher.confluent.3":    "cflt", // Confluent Cloud API key
}

// prefixCaseOK reports whether a value carries its rule's vendor prefix
// in the right case. A rule not in the table (no fixed-case prefix, or
// an already case-sensitive pattern) always passes.
func prefixCaseOK(ruleID, val string) bool {
	want, ok := vendorPrefixes[ruleID]
	if !ok {
		return true
	}
	// The rule matched case-insensitively, so val already starts with
	// `want` in SOME case; require the exact one.
	return strings.HasPrefix(val, want)
}

// boundaryOK reports whether a match is delimited like a real
// credential rather than sliced out of a longer run of the same
// characters. A 44-character window cut from the middle of a Cloudflare
// challenge token fits an IBM key's shape perfectly, and a 224-char
// base64url blob opens with "AQ" often enough to look like a LinkedIn
// access token; neither is a credential. A real key in a page is bounded
// by a quote, equals, colon, angle bracket, slash or whitespace -- never
// by another [A-Za-z0-9_-] byte.
//
// titus's own `\b` only treats [A-Za-z0-9_] as word characters, so a
// base64url `-` neighbour slips past it, and several rules carry no
// `\b` at all; this closes both gaps. (issue #440)
func boundaryOK(before, after []byte) bool {
	if n := len(before); n > 0 && isCredByte(before[n-1]) {
		return false
	}
	if len(after) > 0 && isCredByte(after[0]) {
		return false
	}
	return true
}

func isCredByte(b byte) bool {
	return b == '-' || b == '_' ||
		(b >= '0' && b <= '9') ||
		(b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z')
}

// isChallengeURL reports whether a URL is a bot-check or block
// interstitial rather than the site's own content. Cloudflare serves
// its managed challenge from /cdn-cgi/ paths and tags the challenge
// navigation with a __cf_chl query parameter; its body is per-request
// random base64, so the vendor-prefix rules hit it constantly. Neither
// shape is a page an operator asked us to scan for secrets. The mirror
// of app/importers/crawl.py's _is_challenge_url. (issue #438)
func isChallengeURL(raw string) bool {
	low := strings.ToLower(raw)
	return strings.Contains(low, "/cdn-cgi/") ||
		strings.Contains(low, "__cf_chl")
}

// decimalFraction reports a card-number match that is really the digits
// after the point in "3.4411...": spreadsheet XML and computed ratios are
// full of runs that pass the card checksum (#56).
func decimalFraction(ruleID string, before []byte) bool {
	n := len(before)
	return strings.HasPrefix(ruleID, "np.ccn") && n >= 2 && before[n-1] == '.' &&
		before[n-2] >= '0' && before[n-2] <= '9'
}
