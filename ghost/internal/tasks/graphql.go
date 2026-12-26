package tasks

// graphql: is this a GraphQL endpoint, and what does it give away?
//
// Queries only, never a mutation or a subscription, and every probe is
// built to cost the server nothing: aliases of `__typename`, and a nested
// query about a type that does not exist, which resolves to null at the
// first level. The limits are looked for up to a small fixed number and
// reported as "none seen up to N". This is not a load test.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	neturl "net/url"
	"strings"
	"time"
)

const (
	graphqlBudget  = 30
	graphqlTimeout = 5 * time.Minute
	graphqlAliases = 20
	graphqlDepth   = 12
	graphqlBatch   = 3
)

// graphqlPaths are tried when a task names a site rather than an endpoint.
var graphqlPaths = []string{"/graphql", "/api/graphql", "/graphql/v1", "/v1/graphql", "/graphiql", "/gql", "/query"}

func runGraphQL(ctx context.Context, args map[string]any, _ string) Result {
	return runWebCheck(ctx, args, "graphql", graphqlBudget, graphqlTimeout, checkGraphQL)
}

type gqlReply struct {
	Data   map[string]any `json:"data"`
	Errors []struct {
		Message    string `json:"message"`
		Extensions struct {
			Code string `json:"code"`
		} `json:"extensions"`
	} `json:"errors"`
	status int
}

func (r *gqlReply) messages() string {
	var out []string
	for _, e := range r.Errors {
		out = append(out, e.Message)
	}
	return strings.Join(out, "\n")
}

type gqlClient struct {
	p   *prober
	url string
	get bool
}

func (c gqlClient) raw(ctx context.Context, body string) (*checkAnswer, error) {
	return c.p.do(ctx, http.MethodPost, c.url, body,
		map[string]string{"Content-Type": "application/json", "Accept": "application/json"})
}

func (c gqlClient) ask(ctx context.Context, query string) (*gqlReply, error) {
	var (
		a   *checkAnswer
		err error
	)
	if c.get {
		u, perr := neturl.Parse(c.url)
		if perr != nil {
			return nil, perr
		}
		a, err = c.p.do(ctx, http.MethodGet, withParams(u, map[string]string{"query": query}), "",
			map[string]string{"Accept": "application/json"})
	} else {
		b, _ := json.Marshal(map[string]string{"query": query})
		a, err = c.raw(ctx, string(b))
	}
	if err != nil {
		return nil, err
	}
	r := &gqlReply{status: a.Status}
	_ = json.Unmarshal([]byte(a.Body), r) // Not JSON: an empty reply, which nothing below matches.
	return r, nil
}

// speaks reports whether a reply to `{__typename}` came from GraphQL.
func (r *gqlReply) speaks() (yes, needsLogin bool) {
	if s, ok := r.Data["__typename"].(string); ok && s != "" {
		return true, false
	}
	for _, e := range r.Errors {
		code, msg := strings.ToUpper(e.Extensions.Code), strings.ToLower(e.Message)
		if strings.Contains(code, "GRAPHQL") || strings.Contains(msg, "graphql") ||
			strings.Contains(msg, "__typename") || strings.Contains(msg, "introspection") {
			return true, false
		}
		if code == "UNAUTHENTICATED" || code == "FORBIDDEN" {
			return true, true
		}
	}
	return false, false
}

func checkGraphQL(ctx context.Context, p *prober, u *neturl.URL) checkResult {
	candidates := []string{u.String()}
	if u.Path == "/" && u.RawQuery == "" {
		candidates = candidates[:0]
		for _, path := range graphqlPaths {
			c := *u
			c.Path = path
			candidates = append(candidates, c.String())
		}
	}
	var (
		c     gqlClient
		login bool
		found bool
	)
	for _, target := range candidates {
		for _, get := range []bool{false, true} {
			c = gqlClient{p: p, url: target, get: get}
			r, err := c.ask(ctx, "{__typename}")
			if err != nil {
				return untested("", "%v", trimErr(err))
			}
			if found, login = r.speaks(); found {
				break
			}
			if r.status == http.StatusNotFound {
				break
			}
		}
		if found {
			break
		}
	}
	if !found {
		return checkResult{State: stateNotFound, Reason: "no GraphQL endpoint answered"}
	}
	method := "POST"
	if c.get {
		method = "GET"
	}
	res := checkResult{State: stateFound, URL: c.url, Info: map[string]any{"endpoint": true, "method": method}}
	if login {
		res.Info["needs_login"] = true
		res.Reason = "the endpoint asks for a login, so nothing else could be tested"
		return res
	}
	stopped := func(err error) checkResult {
		res.Info["stopped"] = trimErr(err)
		return res
	}
	how := method + " " + c.url + "\n"

	const intro = "{__schema{queryType{name} mutationType{name} types{name}}}"
	r, err := c.ask(ctx, intro)
	if err != nil {
		return stopped(err)
	}
	schema, open := r.Data["__schema"].(map[string]any)
	res.Info["introspection"] = open
	if open {
		types, _ := schema["types"].([]any)
		own := 0
		for _, t := range types {
			if m, ok := t.(map[string]any); ok {
				if n, _ := m["name"].(string); n != "" && !strings.HasPrefix(n, "__") {
					own++
				}
			}
		}
		_, mutations := schema["mutationType"].(map[string]any)
		res.Info["types"], res.Info["mutations"] = own, mutations
		more := "It defines no mutations."
		if mutations {
			more = "It includes mutations, which were not called."
		}
		res.Findings = append(res.Findings, checkFinding{ID: "graphql-introspection", Severity: "low",
			Title: "GraphQL introspection is enabled",
			Detail: fmt.Sprintf("The endpoint describes its whole schema to anyone who can query it: %d types. %s\n\n%s\nQuery: %s",
				own, more, how, intro)})
	}

	// Misspellings of names most schemas have. The suggestion comes from
	// validation, so no resolver runs.
	const typo = "{usr userz nodee viewr prodct serch}"
	if r, err = c.ask(ctx, typo); err != nil {
		return stopped(err)
	}
	hint := ""
	for _, line := range strings.Split(r.messages(), "\n") {
		if strings.Contains(line, "Did you mean") {
			hint = trunc(line, 200)
			break
		}
	}
	res.Info["suggestions"] = hint != ""
	// With the schema open, suggestions give away nothing more.
	if hint != "" && !open {
		res.Findings = append(res.Findings, checkFinding{ID: "graphql-suggestions", Severity: "low",
			Title: "GraphQL suggests field names although introspection is off",
			Detail: fmt.Sprintf("An unknown field is answered with the names of real ones, so the schema can be recovered by guessing.\n\n%s\nQuery: %s\nAnswer: %s",
				how, typo, hint)})
	}

	if !c.get {
		batch := "[" + strings.TrimSuffix(strings.Repeat(`{"query":"{__typename}"},`, graphqlBatch), ",") + "]"
		a, err := c.raw(ctx, batch)
		if err != nil {
			return stopped(err)
		}
		var many []gqlReply
		_ = json.Unmarshal([]byte(a.Body), &many)
		ok := len(many) == graphqlBatch
		for i := range many {
			s, is := many[i].Data["__typename"].(string)
			ok = ok && is && s != ""
		}
		res.Info["batching"] = ok
		if ok {
			res.Findings = append(res.Findings, checkFinding{ID: "graphql-batching", Severity: "info",
				Title: "GraphQL answers several queries in one request",
				Detail: fmt.Sprintf("%d queries sent as one JSON array were all answered. A limit that counts requests, "+
					"such as one on sign-in attempts, does not count these.\n\n%s\nBody: %s", graphqlBatch, how, batch)})
		}
	}

	var b strings.Builder
	for i := range graphqlAliases {
		fmt.Fprintf(&b, "a%d:__typename ", i)
	}
	if r, err = c.ask(ctx, "{"+b.String()+"}"); err != nil {
		return stopped(err)
	}
	// Facts, not findings: accepting this few is normal.
	if len(r.Data) == graphqlAliases {
		res.Info["aliases"] = fmt.Sprintf("no limit seen up to %d", graphqlAliases)
	} else {
		res.Info["aliases"] = fmt.Sprintf("%d were not all answered", graphqlAliases)
	}
	if open {
		deep := `{__type(name:"OddjobNoSuchType"){` + strings.Repeat("ofType{", graphqlDepth) + "name" +
			strings.Repeat("}", graphqlDepth) + "}}"
		if r, err = c.ask(ctx, deep); err != nil {
			return stopped(err)
		}
		if len(r.Errors) == 0 && r.status == http.StatusOK {
			res.Info["depth"] = fmt.Sprintf("no limit seen up to %d levels", graphqlDepth)
		} else {
			res.Info["depth"] = fmt.Sprintf("%d levels were refused", graphqlDepth)
		}
	}
	return res
}
