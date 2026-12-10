package config

import "testing"

// GHOST_PROXY is a consent to carry traffic into the network this host
// sits on. Anything other than a clear "on" must leave it off.
func TestProxyFromEnv(t *testing.T) {
	cases := map[string]bool{
		"":      false,
		"1":     true,
		"true":  true,
		" ON ":  true,
		"yes":   true,
		"0":     false,
		"off":   false,
		"maybe": false,
	}
	for v, want := range cases {
		t.Run(v, func(t *testing.T) {
			t.Setenv("GHOST_PROXY", v)
			c := Defaults()
			c.FromEnv()
			if c.Proxy != want {
				t.Fatalf("GHOST_PROXY=%q -> Proxy=%v, want %v", v, c.Proxy, want)
			}
		})
	}
}

// The flag is not undone by the environment.
func TestProxyFlagWinsOverEnvOff(t *testing.T) {
	t.Setenv("GHOST_PROXY", "0")
	c := Defaults()
	c.Proxy = true
	c.FromEnv()
	if !c.Proxy {
		t.Fatal("GHOST_PROXY=0 turned off an explicit --proxy")
	}
}
