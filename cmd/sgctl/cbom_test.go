package main

import "testing"

func TestCBOMEdges(t *testing.T) {
	for _, c := range []struct {
		ns           string
		all          bool
		kept, hidden int
	}{
		{"", false, 5, 2}, // unlike the map, keeps the UNKNOWN edge
		{"", true, 7, 0},
		{"ml-serving", false, 0, 1},
		{"ml-serving,payments", true, 3, 0},
	} {
		kept, hidden := cbomEdges(fixture(), c.ns, c.all)
		if len(kept) != c.kept || hidden != c.hidden {
			t.Errorf("%+v: kept %d, hidden %d", c, len(kept), hidden)
		}
	}
}

func TestCBOMFlags(t *testing.T) {
	for _, args := range [][]string{{"-only", "certs"}, {"-o", "cbom.json"}} {
		if err := cmdCBOM(args); err == nil {
			t.Errorf("%v accepted", args)
		}
	}
}
