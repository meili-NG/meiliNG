package egress

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func fakeLookup(records map[string][]string) func(context.Context, string, string) ([]netip.Addr, error) {
	return func(_ context.Context, _ string, host string) ([]netip.Addr, error) {
		raw, ok := records[host]
		if !ok {
			return nil, errors.New("no such host")
		}
		addrs := make([]netip.Addr, len(raw))
		for i, a := range raw {
			addrs[i] = netip.MustParseAddr(a)
		}
		return addrs, nil
	}
}

func mustRules(t *testing.T, entries ...string) Rules {
	t.Helper()
	rules, err := ParseRules(entries)
	if err != nil {
		t.Fatal(err)
	}
	return rules
}

func TestParseRulesRejectsGarbage(t *testing.T) {
	for _, entry := range []string{"", "http://example.com", "10.0.0.0/33", "a..b", "*.", "ex ample.com", "*.*.example.com"} {
		if _, err := ParseRules([]string{entry}); err == nil {
			t.Errorf("ParseRules(%q) succeeded", entry)
		}
	}
}

func TestCheck(t *testing.T) {
	lookup := fakeLookup(map[string][]string{
		"rp.example.com":       {"203.0.113.10"},
		"internal.example.com": {"10.20.1.5"},
		"mixed.example.com":    {"203.0.113.11", "127.0.0.1"},
		"hook.corp.internal":   {"10.30.0.7"},
		"blocked.example.net":  {"203.0.113.12"},
		"meta.example.com":     {"169.254.169.254"},
	})
	checker := &Checker{
		BlockPrivate: true,
		Allow:        mustRules(t, "10.20.0.0/16", "*.corp.internal", "unresolvable.corp.example"),
		Deny:         mustRules(t, "blocked.example.net", "10.20.9.0/24", "203.0.113.11"),
		LookupNetIP:  lookup,
	}

	cases := []struct {
		url     string
		allowed bool
	}{
		{"https://rp.example.com/logout", true},
		{"http://127.0.0.1:8080/admin", false},
		{"http://[::1]/", false},
		{"http://[::ffff:127.0.0.1]/", false},
		{"http://169.254.169.254/latest/meta-data", false},
		{"https://meta.example.com/", false},
		{"http://100.64.1.1/", false},
		{"http://0.0.0.0/", false},
		{"https://internal.example.com/", true},     // 10.20.0.0/16 allowed
		{"http://10.20.9.1/", false},                // deny wins over allow
		{"https://hook.corp.internal/logout", true}, // host allowed
		{"https://corp.internal/", false},           // wildcard is subdomains only; unresolvable
		{"https://mixed.example.com/", false},       // one address denied
		{"https://blocked.example.net/", false},
		{"https://unresolvable.corp.example/", true},
		{"https://nowhere.example.org/", false},
		{"not a url", false},
	}
	for _, c := range cases {
		err := checker.Check(context.Background(), c.url)
		if (err == nil) != c.allowed {
			t.Errorf("Check(%q) = %v, want allowed=%v", c.url, err, c.allowed)
		}
		if err != nil && !errors.Is(err, ErrDenied) {
			t.Errorf("Check(%q) = %v, not ErrDenied", c.url, err)
		}
	}
}

func TestCheckWithoutBlockPrivate(t *testing.T) {
	checker := &Checker{Deny: mustRules(t, "127.0.0.0/8")}
	if err := checker.Check(context.Background(), "http://10.0.0.1/"); err != nil {
		t.Fatalf("private address rejected with BlockPrivate off: %v", err)
	}
	if err := checker.Check(context.Background(), "http://127.0.0.1/"); err == nil {
		t.Fatal("denied address accepted")
	}
}
