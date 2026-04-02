package main

import (
	"fmt"
	"strings"
)

func FormatText(assets []Asset, answers []string) string {
	var b strings.Builder
	b.WriteString("services:\n")
	for _, asset := range assets {
		if asset.Port > 0 {
			b.WriteString(fmt.Sprintf("%d/%s %s:\n", asset.Port, asset.Proto, displayServiceType(asset.ServiceType)))
		} else {
			b.WriteString(displayServiceType(asset.ServiceType) + ":\n")
		}
		if asset.Name != "" {
			b.WriteString("Name=" + asset.Name + "\n")
		}
		for _, ip := range asset.IPv4 {
			b.WriteString("IPv4=" + ip + "\n")
		}
		for _, ip := range asset.IPv6 {
			b.WriteString("IPv6=" + ip + "\n")
		}
		if asset.Hostname != "" {
			b.WriteString("Hostname=" + asset.Hostname + "\n")
		}
		if asset.TTL > 0 {
			b.WriteString(fmt.Sprintf("TTL=%d\n", asset.TTL))
		}
		for _, line := range asset.Banner {
			b.WriteString(line + "\n")
		}
	}

	b.WriteString("answers:\n")
	b.WriteString("PTR:\n")
	for _, answer := range answers {
		if !strings.HasSuffix(answer, ".local") {
			answer += ".local"
		}
		b.WriteString(answer + "\n")
	}
	return b.String()
}

func displayServiceType(in string) string {
	in = strings.TrimSpace(in)
	in = strings.TrimPrefix(in, "_")
	in = strings.TrimSuffix(in, ".")
	in = strings.TrimSuffix(in, "_tcp")
	in = strings.TrimSuffix(in, "_udp")
	in = strings.ReplaceAll(in, "._", " ")
	in = strings.ReplaceAll(in, ".", " ")
	in = strings.ReplaceAll(in, "_", "")
	return strings.TrimSpace(in)
}
