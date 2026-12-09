package tasks

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/projectdiscovery/katana/pkg/types"
)

// What a katana task was asked to do, read out of its arguments once.
//
// Separate from runKatana so the whole mapping from task arguments to
// katana's library Options can be tested without a network, and so
// the defaults live in one place that the server mirrors
// (backend/app/katanaargs.py). Everything here is driven through the
// linked library -- `types.Options` and the engines under
// pkg/engine -- never a katana binary.
//
// # Defaults, and why
//
// Read-only analysis of what the crawl already fetched is ON: JS
// endpoint scraping, jsluice, form extraction, technology detection,
// the knowledge base (page-type and form classification), endpoint
// classification, secret detection and OpenAPI/Swagger GET-endpoint
// discovery. None of them sends anything a plain crawl would not,
// except that OpenAPI discovery requests the GET endpoints a spec
// lists -- on the same in-scope hosts the crawl is already walking.
//
// Anything that changes what is SENT is opt-in: submitting forms,
// a browser executing the site's code, and asking a third party
// whether a found credential is live.
type katanaConfig struct {
	Depth       int
	Concurrency int
	RateLimit   int
	TimeoutS    int
	Retries     int
	Delay       int
	MaxURLs     int
	// Per registrable domain. Defaults to MaxURLs, so the depth-10
	// default cannot turn into an unbounded walk of a large site:
	// katana stops enqueueing once a domain has had this many.
	MaxDomainPages int
	Deadline       time.Duration

	FieldScope string   // rdn (default) or fqdn; never wider
	Scope      []string // URL regexes a crawled URL must match
	OutOfScope []string // URL regexes a crawled URL must not match

	Strategy          string
	KnownFiles        string
	JSCrawl           bool
	JSLuice           bool
	FormExtraction    bool
	TechDetect        bool
	KnowledgeBase     bool
	Endpoints         bool
	Secrets           bool
	ValidateSecrets   bool
	OpenAPI           bool
	MaxSpecEndpoints  int
	FormFill          bool
	Headless          string // off | headless | hybrid
	XHR               bool
	IgnoreQueryParams bool
	FilterSimilar     bool
	PathClimb         bool
	DisableRedirects  bool
	TLSImpersonate    bool
	ExtensionsMatch   []string
	ExtensionFilter   []string
	PageLoadStrategy  string
}

// katanaDefaultDepth is what the operator asked for: deep enough to
// reach what a real application hides several clicks down. It is
// bounded by `max_urls`, `max_domain_pages` and the task deadline,
// not by itself.
const katanaDefaultDepth = 10

func parseKatanaConfig(args map[string]any) (katanaConfig, error) {
	c := katanaConfig{
		Depth:            intOr(args, "depth", katanaDefaultDepth),
		Concurrency:      intOr(args, "concurrency", 5),
		RateLimit:        intOr(args, "rate", 150),
		TimeoutS:         intOr(args, "timeout_s", 10),
		Retries:          intOr(args, "retries", 1),
		Delay:            intOr(args, "delay_s", 0),
		MaxURLs:          intOr(args, "max_urls", 5000),
		Deadline:         timeout(args, 45*time.Minute),
		Strategy:         "depth-first",
		KnownFiles:       "all",
		JSCrawl:          boolOr(args, "js_crawl", true),
		JSLuice:          boolOr(args, "jsluice", true),
		FormExtraction:   boolOr(args, "form_extraction", true),
		TechDetect:       boolOr(args, "tech_detect", true),
		KnowledgeBase:    boolOr(args, "knowledge_base", true),
		Endpoints:        boolOr(args, "endpoints", true),
		Secrets:          boolOr(args, "secrets", true),
		ValidateSecrets:  boolOr(args, "validate_secrets", false),
		OpenAPI:          boolOr(args, "openapi", true),
		MaxSpecEndpoints: intOr(args, "max_spec_endpoints", 500),
		// Off unless named: it SUBMITS forms on the client's system.
		FormFill:          boolOr(args, "form_fill", false),
		XHR:               boolOr(args, "xhr", true),
		IgnoreQueryParams: boolOr(args, "ignore_query_params", false),
		FilterSimilar:     boolOr(args, "filter_similar", false),
		PathClimb:         boolOr(args, "path_climb", false),
		DisableRedirects:  boolOr(args, "disable_redirects", false),
		TLSImpersonate:    boolOr(args, "tls_impersonate", false),
		ExtensionsMatch:   stringsArg(args, "extensions_match"),
		ExtensionFilter:   stringsArg(args, "extension_filter"),
	}
	c.MaxDomainPages = intOr(args, "max_domain_pages", c.MaxURLs)

	// `subdomains` used to select katana's `dn` field scope. `dn` is
	// a KEYWORD match -- any host whose name merely contains the
	// domain's label, so `acme` admits `acme-lookalike.example` --
	// which is wider than anything an engagement authorises. `rdn`
	// already covers every subdomain of the registrable domain, which
	// is what the flag meant, so it now maps there.
	c.FieldScope = "rdn"
	if fs := strings.ToLower(str(args, "field_scope")); fs != "" {
		switch fs {
		case "rdn", "fqdn":
			c.FieldScope = fs
		default:
			// `dn` and custom regexes are refused, not ignored: both
			// WIDEN scope, and a task that asked for them must not
			// silently run as something else.
			return c, fmt.Errorf("field_scope %q: only rdn or fqdn "+
				"(dn and custom patterns widen the crawl's scope)", fs)
		}
	}
	// Narrowing only. katana ANDs these with the field scope -- a URL
	// must pass the host rule and then match an in-scope regex -- so
	// no value here can admit a host the field scope refused.
	c.Scope = stringsArg(args, "scope")
	c.OutOfScope = stringsArg(args, "out_of_scope")
	for _, list := range [][]string{c.Scope, c.OutOfScope} {
		for _, re := range list {
			if _, err := regexp.Compile(re); err != nil {
				return c, fmt.Errorf("scope regex %q: %w", re, err)
			}
		}
	}

	if s := strings.ToLower(str(args, "strategy")); s != "" {
		if s != "depth-first" && s != "breadth-first" {
			return c, fmt.Errorf("strategy %q: depth-first or breadth-first", s)
		}
		c.Strategy = s
	}
	if v, ok := args["known_files"]; ok {
		switch s := strings.ToLower(fmt.Sprint(v)); s {
		case "false", "", "off", "none":
			c.KnownFiles = ""
		case "true", "all":
			c.KnownFiles = "all"
		case "robotstxt", "sitemapxml":
			c.KnownFiles = s
		default:
			return c, fmt.Errorf("known_files %q: all, robotstxt, sitemapxml or off", s)
		}
	}
	// katana refuses known-files below depth 3 on its CLI; the library
	// simply finds nothing useful. Off rather than an error, so an
	// operator asking for depth 1 gets depth 1.
	if c.Depth < 3 {
		c.KnownFiles = ""
	}

	// `headless` is a switch (true -> the pure headless engine) or the
	// engine name. Off by default: a browser is the heaviest thing a
	// ghost runs (see capacity.kindMemMB, which sizes `screenshot` and
	// not `katana` for one) and it executes the client's JavaScript,
	// which is a larger act than requesting the links it names.
	c.Headless = "off"
	switch v := args["headless"].(type) {
	case bool:
		if v {
			c.Headless = "headless"
		}
	case string:
		switch s := strings.ToLower(strings.TrimSpace(v)); s {
		case "", "off", "false", "standard":
		case "on", "true", "headless":
			c.Headless = "headless"
		case "hybrid":
			c.Headless = "hybrid"
		default:
			return c, fmt.Errorf("headless %q: off, headless or hybrid", s)
		}
	}
	if s := strings.ToLower(str(args, "page_load_strategy")); s != "" {
		switch s {
		case "heuristic", "load", "domcontentloaded", "networkidle", "none":
			c.PageLoadStrategy = s
		default:
			return c, fmt.Errorf("page_load_strategy %q", s)
		}
	}
	return c, nil
}

// options is the katana library configuration for this task, without
// the callbacks and the run-time pieces (browser path, context) that
// runKatana fills in.
//
// Deliberately NOT set, so that NewCrawlerOptions does not do them on
// our behalf:
//
//   - KnowledgeBase. katana's own path is dit.New(), which looks for
//     the model in the working directory and in $HOME/.dit and
//     downloads it into $HOME when absent. The classifier is loaded
//     by katanaClassifier instead, from the ghost's work dir, and a
//     failed download leaves the crawl running without it.
//   - Secrets / ValidateSecrets. katana's extractor reports a rule
//     name and drops the value and the location, which leaves the
//     server nothing to store or prove. katanaSecrets is the same
//     Titus scanner, keeping both.
func (c katanaConfig) options() *types.Options {
	o := &types.Options{
		MaxDepth:               c.Depth,
		FieldScope:             c.FieldScope,
		Scope:                  c.Scope,
		OutOfScope:             c.OutOfScope,
		Timeout:                c.TimeoutS,
		Retries:                c.Retries,
		Delay:                  c.Delay,
		Concurrency:            c.Concurrency,
		Parallelism:            c.Concurrency,
		RateLimit:              c.RateLimit,
		Strategy:               c.Strategy,
		KnownFiles:             c.KnownFiles,
		ScrapeJSResponses:      c.JSCrawl,
		ScrapeJSLuiceResponses: c.JSLuice,
		FormExtraction:         c.FormExtraction,
		AutomaticFormFill:      c.FormFill,
		TechDetect:             c.TechDetect,
		Endpoints:              c.Endpoints,
		XhrExtraction:          c.XHR,
		IgnoreQueryParams:      c.IgnoreQueryParams,
		FilterSimilar:          c.FilterSimilar,
		PathClimb:              c.PathClimb,
		DisableRedirects:       c.DisableRedirects,
		TlsImpersonate:         c.TLSImpersonate,
		ExtensionsMatch:        c.ExtensionsMatch,
		ExtensionFilter:        c.ExtensionFilter,
		MaxDomainPages:         c.MaxDomainPages,
		// The task deadline, enforced by katana too. Without it the
		// select in runKatana returned on time and the crawl kept
		// running in the background until Close.
		CrawlDuration:    c.Deadline,
		PageLoadStrategy: c.PageLoadStrategy,
		// Without this katana reads NO response body and finds no
		// links. katana's CLI defaults it to 4 MB; building Options
		// directly leaves it at zero, and nothing errors.
		BodyReadSize: 4 * 1024 * 1024,
		Silent:       true,
		// Never updates itself and never phones home.
		DisableUpdateCheck: true,
	}
	switch c.Headless {
	case "headless":
		o.Headless = true
	case "hybrid":
		o.HeadlessHybrid = true
		// katana's own runner turns form fill off under hybrid --
		// "incorrect implementation" -- and the library does not, so
		// it is done here to match.
		o.AutomaticFormFill = false
	}
	return o
}

// summary names the switches a run used, for the result. "Was the
// knowledge base on for this crawl" is otherwise unanswerable once
// the defaults move.
func (c katanaConfig) summary() map[string]any {
	return map[string]any{
		"depth": c.Depth, "field_scope": c.FieldScope,
		"scope": c.Scope, "out_of_scope": c.OutOfScope,
		"max_urls": c.MaxURLs, "max_domain_pages": c.MaxDomainPages,
		"deadline_s": int(c.Deadline / time.Second), "strategy": c.Strategy,
		"known_files": c.KnownFiles, "js_crawl": c.JSCrawl, "jsluice": c.JSLuice,
		"form_extraction": c.FormExtraction, "form_fill": c.FormFill,
		"tech_detect": c.TechDetect, "knowledge_base": c.KnowledgeBase,
		"endpoints": c.Endpoints, "secrets": c.Secrets,
		"validate_secrets": c.ValidateSecrets, "openapi": c.OpenAPI,
		"headless": c.Headless, "xhr": c.XHR,
	}
}
