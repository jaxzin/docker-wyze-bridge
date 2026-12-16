package main

import "testing"

func TestDiscoverInStages(t *testing.T) {
	seen := make(map[string]bool)
	for _, first := range []string{"north", "east"} {
		clear(seen)
		for i, ids := range [][]string{{first, first}, {}, {"east", "north"}, {"north", "east"}} {
			if got := len(missingCameras(seen, ids)); got != 1-i%2 {
				t.Fatal(first, i, got)
			}
		}
	}
}
