package tier

import "testing"

func TestLookup(t *testing.T) {
	cases := []struct {
		id   uint16
		name string
		tier Tier
	}{
		{0x001d, "x25519", Classical},
		{0x0017, "secp256r1", Classical},
		{0x11ec, "X25519MLKEM768", PQ},
		{0x11eb, "SecP256r1MLKEM768", PQ},
		{0x11ed, "SecP384r1MLKEM1024", CNSA2},
		{0x0202, "MLKEM1024", CNSA2},
		{0x0201, "MLKEM768", PQ},
		{0x1a1a, "GREASE(0x1a1a)", Unknown},
		{0xbeef, "0xbeef", Unknown},
	}
	for _, c := range cases {
		g := Lookup(c.id)
		if g.Name != c.name || g.Tier != c.tier {
			t.Errorf("Lookup(0x%04x) = %s/%s, want %s/%s", c.id, g.Name, g.Tier, c.name, c.tier)
		}
	}
}

func TestWorst(t *testing.T) {
	if got := Worst(PQ, Classical); got != Classical {
		t.Errorf("Worst(PQ, Classical) = %s", got)
	}
	if got := Worst(CNSA2, PQ); got != PQ {
		t.Errorf("Worst(CNSA2, PQ) = %s", got)
	}
	if got := Worst("", CNSA2); got != CNSA2 {
		t.Errorf("Worst(\"\", CNSA2) = %s", got)
	}
	if got := Worst(Plaintext, Unknown); got != Unknown {
		t.Errorf("Worst(Plaintext, Unknown) = %s, want Unknown", got)
	}
}

func TestIsGREASE(t *testing.T) {
	for _, v := range []uint16{0x0a0a, 0x1a1a, 0xfafa} {
		if !IsGREASE(v) {
			t.Errorf("IsGREASE(0x%04x) = false", v)
		}
	}
	for _, v := range []uint16{0x001d, 0x11ec, 0x0a1a} {
		if IsGREASE(v) {
			t.Errorf("IsGREASE(0x%04x) = true", v)
		}
	}
}
