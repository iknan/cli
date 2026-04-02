package main

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Filters []TargetFilter
	Ports   []PortRange
	Timeout time.Duration
	JSON    bool
	NoProbe bool
}

type TargetFilter struct {
	Prefix netip.Prefix
}

type PortRange struct {
	Start int
	End   int
}

func (r PortRange) Contains(port int) bool {
	return port >= r.Start && port <= r.End
}

func ParseTargetFilters(input string) ([]TargetFilter, error) {
	parts := splitAndTrim(input)
	if len(parts) == 0 {
		return nil, fmt.Errorf("empty cidr list")
	}

	filters := make([]TargetFilter, 0, len(parts))
	for _, part := range parts {
		if strings.Contains(part, "/") {
			prefix, err := netip.ParsePrefix(part)
			if err != nil {
				return nil, fmt.Errorf("parse cidr %q: %w", part, err)
			}
			filters = append(filters, TargetFilter{Prefix: prefix.Masked()})
			continue
		}

		addr, err := netip.ParseAddr(part)
		if err != nil {
			return nil, fmt.Errorf("parse ip %q: %w", part, err)
		}
		bits := 128
		if addr.Is4() {
			bits = 32
		}
		filters = append(filters, TargetFilter{
			Prefix: netip.PrefixFrom(addr, bits),
		})
	}
	return filters, nil
}

func ParsePortRanges(input string) ([]PortRange, error) {
	parts := splitAndTrim(input)
	if len(parts) == 0 {
		return nil, fmt.Errorf("empty port range")
	}

	ranges := make([]PortRange, 0, len(parts))
	for _, part := range parts {
		if strings.Contains(part, "-") {
			bounds := strings.SplitN(part, "-", 2)
			start, err := strconv.Atoi(strings.TrimSpace(bounds[0]))
			if err != nil {
				return nil, fmt.Errorf("parse port %q: %w", bounds[0], err)
			}
			end, err := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err != nil {
				return nil, fmt.Errorf("parse port %q: %w", bounds[1], err)
			}
			if err := validatePort(start); err != nil {
				return nil, err
			}
			if err := validatePort(end); err != nil {
				return nil, err
			}
			if start > end {
				return nil, fmt.Errorf("invalid port range %q: start greater than end", part)
			}
			ranges = append(ranges, PortRange{Start: start, End: end})
			continue
		}

		port, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("parse port %q: %w", part, err)
		}
		if err := validatePort(port); err != nil {
			return nil, err
		}
		ranges = append(ranges, PortRange{Start: port, End: port})
	}

	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].Start == ranges[j].Start {
			return ranges[i].End < ranges[j].End
		}
		return ranges[i].Start < ranges[j].Start
	})
	return mergePortRanges(ranges), nil
}

func validatePort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("port out of range: %d", port)
	}
	return nil
}

func mergePortRanges(in []PortRange) []PortRange {
	if len(in) == 0 {
		return nil
	}
	out := []PortRange{in[0]}
	for _, current := range in[1:] {
		last := &out[len(out)-1]
		if current.Start <= last.End+1 {
			if current.End > last.End {
				last.End = current.End
			}
			continue
		}
		out = append(out, current)
	}
	return out
}

func splitAndTrim(input string) []string {
	raw := strings.Split(input, ",")
	out := make([]string, 0, len(raw))
	for _, part := range raw {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func containsIP(filters []TargetFilter, ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	for _, filter := range filters {
		if filter.Prefix.Contains(addr.Unmap()) {
			return true
		}
	}
	return false
}

func containsPort(ranges []PortRange, port int) bool {
	for _, r := range ranges {
		if r.Contains(port) {
			return true
		}
	}
	return false
}
