package config

import "testing"

// GHOST_INSECURE is how a provisioned cloud Ghost is told to accept a
// self-signed Oddjob certificate. Truthy spellings turn verification
// off; anything else, including a typo, leaves it on.
func TestFromEnvInsecure(t *testing.T) {
	cases := []struct {
		env  string
		flag bool
		want bool
	}{
		{"", false, false},
		{"1", false, true},
		{"true", false, true},
		{" TRUE ", false, true},
		{"yes", false, true},
		{"on", false, true},
		{"0", false, false},
		{"false", false, false},
		{"off", false, false},
		{"maybe", false, false}, // unrecognised fails closed
		{"", true, true},        // the flag still works on its own
		{"0", true, true},       // and the env cannot undo an explicit flag
	}
	for _, tc := range cases {
		t.Setenv("GHOST_INSECURE", tc.env)
		c := Defaults()
		c.Insecure = tc.flag
		c.FromEnv()
		if c.Insecure != tc.want {
			t.Errorf("GHOST_INSECURE=%q flag=%v: Insecure=%v, want %v",
				tc.env, tc.flag, c.Insecure, tc.want)
		}
	}
}
