// Tests for code/countryinfo/go, copied next to countryinfo.go by report.sh. One deliberate failure and a skip;
// TestProfileLoad runs main for a second when COUNTRYINFO_PROFILE is set, for CPU profiles.
package main

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func run(t *testing.T) []string {
	t.Helper()
	path := os.Getenv("COUNTRYINFO_DATA")
	if path == "" {
		t.Fatal("COUNTRYINFO_DATA not set")
	}
	out, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	oldArgs, oldStdout := os.Args, os.Stdout
	os.Args, os.Stdout = []string{"countryinfo", path}, out
	main()
	os.Args, os.Stdout = oldArgs, oldStdout
	raw, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

func population(t *testing.T, line string) int64 {
	t.Helper()
	value, err := strconv.ParseInt(strings.Fields(line)[1], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestSortedByPopulation(t *testing.T) {
	lines := run(t)
	for i := 1; i < len(lines)-1; i++ {
		if population(t, lines[i]) > population(t, lines[i-1]) {
			t.Errorf("line %d not sorted: %q after %q", i, lines[i], lines[i-1])
		}
	}
}

func TestTotalIsSum(t *testing.T) {
	lines := run(t)
	var sum int64
	for _, line := range lines[:len(lines)-1] {
		sum += population(t, line)
	}
	if total := population(t, lines[len(lines)-1]); total != sum {
		t.Errorf("total %d, sum %d", total, sum)
	}
}

func TestDeliberateFailure(t *testing.T) {
	t.Log("stdout captured for the report")
	if first := strings.Fields(run(t)[0])[0]; first != "atlantis" {
		t.Errorf("deliberate failure for report importers: first country %q, want %q", first, "atlantis")
	}
}

func TestSkipped(t *testing.T) {
	t.Skip("deliberate skip: CSV input is covered by the C version")
}

func TestProfileLoad(t *testing.T) {
	if os.Getenv("COUNTRYINFO_PROFILE") == "" {
		t.Skip("set COUNTRYINFO_PROFILE to run")
	}
	devnull, err := os.Create(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer devnull.Close()
	oldArgs, oldStdout := os.Args, os.Stdout
	os.Args, os.Stdout = []string{"countryinfo", os.Getenv("COUNTRYINFO_DATA")}, devnull
	defer func() { os.Args, os.Stdout = oldArgs, oldStdout }()
	for start := time.Now(); time.Since(start) < time.Second; {
		main()
	}
}
