package main

import (
	"net"
	"testing"

	"github.com/grandcat/zeroconf"
)

func TestNormalizeEntriesKeepsPortlessMetadata(t *testing.T) {
	entries := []*zeroconf.ServiceEntry{
		func() *zeroconf.ServiceEntry {
			entry := zeroconf.NewServiceEntry("slw-nas(AFP)", "_device-info._tcp", "local.")
			entry.HostName = "slw-nas.local."
			entry.TTL = 10
			entry.Text = []string{"model=Xserve"}
			entry.AddrIPv4 = []net.IP{net.ParseIP("192.168.3.107")}
			return entry
		}(),
	}

	cfg := Config{
		Filters: mustFilters(t, "192.168.3.0/24"),
		Ports:   []PortRange{{Start: 1, End: 65535}},
	}

	assets := normalizeEntries(entries, cfg)
	if len(assets) != 1 {
		t.Fatalf("expected 1 asset, got %d", len(assets))
	}
	if assets[0].Port != 0 {
		t.Fatalf("expected portless metadata asset, got port %d", assets[0].Port)
	}
	if len(assets[0].Banner) != 1 || assets[0].Banner[0] != "model=Xserve" {
		t.Fatalf("unexpected banner: %#v", assets[0].Banner)
	}
}

func mustFilters(t *testing.T, input string) []TargetFilter {
	t.Helper()
	filters, err := ParseTargetFilters(input)
	if err != nil {
		t.Fatalf("ParseTargetFilters error: %v", err)
	}
	return filters
}
