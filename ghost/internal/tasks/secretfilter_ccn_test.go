package tasks

import "testing"

// 4532015112830366 is the worked example in the card rule's own definition.
func TestDecimalFractionIsNotACardNumber(t *testing.T) {
	count := func(body string) int {
		k, err := newKatanaSecrets()
		if err != nil {
			t.Fatalf("newKatanaSecrets: %v", err)
		}
		defer func() { _ = k.Close() }()
		k.scan(body, "https://www.acme.example/sheet.xml")
		return len(k.results())
	}
	if n := count(`card number: "4532015112830366"`); n != 1 {
		t.Fatalf("control: got %d hits, want 1", n)
	}
	if n := count(`card <Data ss:Type="Number">3.4532015112830366</Data>`); n != 0 {
		t.Fatalf("decimal fraction: got %d hits, want 0", n)
	}
	if decimalFraction("np.ccn.1", []byte("number is. ")) || !decimalFraction("np.ccn.1", []byte("x 3.")) {
		t.Fatal("decimalFraction boundary")
	}
}
