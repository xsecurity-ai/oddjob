package tasks

import (
	"encoding/json"
	"fmt"
	neturl "net/url"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// OpenAPI and Swagger specs the crawl happened to fetch.
//
// katana v1.8.0 has no spec parser -- it reads a spec as text, which
// yields a handful of strings that look like paths and misses the
// rest. Upstream added one after 1.9.0 (projectdiscovery/katana#2128,
// not in any release at the time of writing), and 1.9.0 itself needs
// a newer Go than the ghost builds with. So the same behaviour is done
// here, around the library rather than inside it:
//
//   - a response whose body is a Swagger 2.0 or OpenAPI 3 document is
//     read for every operation it lists;
//   - every operation is REPORTED, whatever its method, because "the
//     API has a DELETE /users/{id}" is a fact about the application
//     and costs nothing to record;
//   - only GET operations are REQUESTED, and only when every path
//     template can be filled from the spec's own example, default or
//     enum values. A crawl never sends the POST or DELETE a spec
//     lists, and never invents an identifier.
//
// Requesting goes back through the same katana crawler, so the scope
// manager, rate limit, per-domain page cap and deadline all apply to
// it exactly as they do to a link.

type specEndpoint struct {
	Spec   string `json:"spec"`
	Method string `json:"method"`
	Path   string `json:"path"`
	// The address it resolves to, where every template was filled.
	URL string `json:"url,omitempty"`
	// Whether it was handed to the crawler. False for every non-GET,
	// for a path with an unfillable parameter, and for an address the
	// scope manager refused.
	Requested bool   `json:"requested"`
	Why       string `json:"why,omitempty"`
}

var specMethods = []string{"get", "put", "post", "delete", "options",
	"head", "patch", "trace"}

var pathParamRe = regexp.MustCompile(`\{([^{}/]+)\}`)

// parseSpec reads one response body as a spec. ok is false for
// anything that is not one, which is nearly every response.
func parseSpec(specURL, contentType, body string) ([]specEndpoint, bool) {
	b := strings.TrimSpace(body)
	if b == "" || len(b) > 8<<20 {
		return nil, false
	}
	// Cheap test before parsing: every spec names its version.
	if !strings.Contains(b, "openapi") && !strings.Contains(b, "swagger") {
		return nil, false
	}
	var doc map[string]any
	if strings.HasPrefix(b, "{") {
		if json.Unmarshal([]byte(b), &doc) != nil {
			return nil, false
		}
	} else {
		// YAML only where the response says it is YAML. Most HTML
		// parses as a YAML scalar and a few pages as a mapping; the
		// version and `paths` checks below would catch them, but
		// there is no reason to parse every page on the site twice.
		p := strings.ToLower(specURL)
		if !strings.Contains(strings.ToLower(contentType), "yaml") &&
			!strings.HasSuffix(strings.SplitN(p, "?", 2)[0], ".yaml") &&
			!strings.HasSuffix(strings.SplitN(p, "?", 2)[0], ".yml") {
			return nil, false
		}
		if yaml.Unmarshal([]byte(b), &doc) != nil {
			return nil, false
		}
	}
	_, v3 := doc["openapi"]
	_, v2 := doc["swagger"]
	paths, _ := doc["paths"].(map[string]any)
	if (!v3 && !v2) || paths == nil {
		return nil, false
	}
	base := specBase(specURL, doc, v3)

	keys := make([]string, 0, len(paths))
	for k := range paths {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []specEndpoint
	for _, p := range keys {
		item, _ := paths[p].(map[string]any)
		if item == nil {
			continue
		}
		shared := asList(item["parameters"])
		for _, m := range specMethods {
			op, ok := item[m].(map[string]any)
			if !ok {
				continue
			}
			e := specEndpoint{Spec: specURL, Method: strings.ToUpper(m), Path: p}
			params := append(append([]any{}, shared...),
				asList(op["parameters"])...)
			filled, missing := fillPath(p, params, doc)
			switch {
			case base == "":
				e.Why = "no usable server address in the spec"
			case missing != "":
				e.Why = fmt.Sprintf("no example, default or enum for {%s}", missing)
			default:
				e.URL = joinURL(base, filled)
				if m != "get" {
					e.Why = "recorded, not requested: only GET is sent"
				}
			}
			out = append(out, e)
		}
	}
	return out, true
}

// specBase is the address paths are relative to: OpenAPI 3's first
// server, Swagger 2's scheme+host+basePath, or the spec's own origin.
func specBase(specURL string, doc map[string]any, v3 bool) string {
	su, err := neturl.Parse(specURL)
	if err != nil {
		return ""
	}
	if v3 {
		for _, s := range asList(doc["servers"]) {
			sm, _ := s.(map[string]any)
			raw, _ := sm["url"].(string)
			if raw == "" {
				continue
			}
			// Server variables take their declared default.
			vars, _ := sm["variables"].(map[string]any)
			raw = pathParamRe.ReplaceAllStringFunc(raw, func(t string) string {
				name := t[1 : len(t)-1]
				vm, _ := vars[name].(map[string]any)
				if d, ok := vm["default"]; ok {
					return fmt.Sprint(d)
				}
				return t
			})
			if strings.Contains(raw, "{") {
				continue
			}
			ref, err := neturl.Parse(raw)
			if err != nil {
				continue
			}
			return strings.TrimRight(su.ResolveReference(ref).String(), "/")
		}
		return su.Scheme + "://" + su.Host
	}
	host, _ := doc["host"].(string)
	if host == "" {
		host = su.Host
	}
	// The scheme the spec was served over, if the spec allows it;
	// otherwise the first web scheme it names.
	scheme := su.Scheme
	if schemes := asList(doc["schemes"]); len(schemes) > 0 {
		ok := false
		for _, s := range schemes {
			ok = ok || s == su.Scheme
		}
		if !ok {
			for _, s := range schemes {
				if v, _ := s.(string); v == "https" || v == "http" {
					scheme = v
					break
				}
			}
		}
	}
	bp, _ := doc["basePath"].(string)
	return strings.TrimRight(scheme+"://"+host+"/"+strings.TrimLeft(bp, "/"), "/")
}

// fillPath substitutes every {name} in p from the parameters' own
// example, default or first enum value. missing names the first one
// it could not fill.
func fillPath(p string, params []any, doc map[string]any) (string, string) {
	values := map[string]string{}
	for _, raw := range params {
		pm, _ := raw.(map[string]any)
		if ref, ok := pm["$ref"].(string); ok {
			pm = resolveRef(doc, ref)
		}
		if pm == nil || pm["in"] != "path" {
			continue
		}
		name, _ := pm["name"].(string)
		if name == "" {
			continue
		}
		if v, ok := exampleOf(pm); ok {
			values[name] = v
		} else if sch, _ := pm["schema"].(map[string]any); sch != nil {
			if v, ok := exampleOf(sch); ok {
				values[name] = v
			}
		}
	}
	missing := ""
	out := pathParamRe.ReplaceAllStringFunc(p, func(t string) string {
		name := t[1 : len(t)-1]
		if v, ok := values[name]; ok {
			return neturl.PathEscape(v)
		}
		if missing == "" {
			missing = name
		}
		return t
	})
	return out, missing
}

func exampleOf(m map[string]any) (string, bool) {
	for _, k := range []string{"example", "default"} {
		if v, ok := m[k]; ok && v != nil {
			if s := fmt.Sprint(v); s != "" {
				return s, true
			}
		}
	}
	if e := asList(m["enum"]); len(e) > 0 && e[0] != nil {
		return fmt.Sprint(e[0]), true
	}
	return "", false
}

// resolveRef follows a local `#/a/b/c` reference, one level. Remote
// references are not fetched: that would be a request to wherever the
// spec's author pointed.
func resolveRef(doc map[string]any, ref string) map[string]any {
	if !strings.HasPrefix(ref, "#/") {
		return nil
	}
	var cur any = doc
	for _, part := range strings.Split(ref[2:], "/") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")]
	}
	m, _ := cur.(map[string]any)
	return m
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

func joinURL(base, path string) string {
	return strings.TrimRight(base, "/") + "/" + strings.TrimLeft(path, "/")
}
