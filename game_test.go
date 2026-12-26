package main

import (
	"bufio"
	"io"
	"strings"
	"testing"
)

func TestReadScanGoal(t *testing.T) {
	cases := map[string]bool{"\n": false, "1\n": false, "2\n": true, "x\n2\n": true, "": false}
	for input, want := range cases {
		if got := readScanGoal(bufio.NewReader(strings.NewReader(input)), io.Discard); got != want {
			t.Fatalf("input %q: got %v, want %v", input, got, want)
		}
	}
}