package main

import (
	"strings"
	"testing"
)

func TestParsePortRanges(t *testing.T) {
	got, err := ParsePortRanges("80,81-83,82,1000-1001")
	if err != nil {
		t.Fatalf("ParsePortRanges returned error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 merged ranges, got %d", len(got))
	}
	if got[0].Start != 80 || got[0].End != 83 {
		t.Fatalf("unexpected first range: %#v", got[0])
	}
	if got[1].Start != 1000 || got[1].End != 1001 {
		t.Fatalf("unexpected second range: %#v", got[1])
	}
}

func TestParseTargetFilters(t *testing.T) {
	got, err := ParseTargetFilters("192.168.1.0/24,10.0.0.8")
	if err != nil {
		t.Fatalf("ParseTargetFilters returned error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 filters, got %d", len(got))
	}
	if got[0].Prefix.String() != "192.168.1.0/24" {
		t.Fatalf("unexpected first prefix: %s", got[0].Prefix)
	}
	if got[1].Prefix.String() != "10.0.0.8/32" {
		t.Fatalf("unexpected second prefix: %s", got[1].Prefix)
	}
}

func TestFormatTextIncludesTXTWithoutProbeAndPortlessService(t *testing.T) {
	output := FormatText([]Asset{
		{
			ServiceType: "device-info._tcp",
			Name:        "slw-nas(AFP)",
			Hostname:    "slw-nas.local",
			IPv4:        []string{"192.168.3.107"},
			IPv6:        []string{"fe80::265e:beff:fe69:a313"},
			TTL:         10,
			Banner:      []string{"model=Xserve"},
		},
		{
			ServiceType: "qdiscover._tcp",
			Name:        "slw-nas",
			Hostname:    "slw-nas.local",
			Port:        5000,
			Proto:       "tcp",
			IPv4:        []string{"192.168.3.107"},
			TTL:         10,
			Banner:      []string{"accessType=https", "accessPort=86", "model=TS-X64"},
		},
	}, []string{"_device-info._tcp", "_qdiscover._tcp"})

	for _, want := range []string{
		"device-info:",
		"model=Xserve",
		"5000/tcp qdiscover:",
		"accessType=https",
		"accessPort=86",
		"model=TS-X64",
		"_device-info._tcp.local",
		"_qdiscover._tcp.local",
	} {
		if !strings.Contains(output, want) {
			t.Fatalf("missing %q in output:\n%s", want, output)
		}
	}
}
