package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/grandcat/zeroconf"
)

var fallbackServiceTypes = []string{
	"_http._tcp",
	"_https._tcp",
	"_workstation._tcp",
	"_smb._tcp",
	"_device-info._tcp",
	"_device-info._udp",
	"_afpovertcp._tcp",
	"_qdiscover._tcp",
	"_ipp._tcp",
	"_printer._tcp",
	"_airplay._tcp",
	"_raop._tcp",
}

type Asset struct {
	ServiceType string   `json:"service_type"`
	ServiceName string   `json:"service_name"`
	Name        string   `json:"name"`
	Hostname    string   `json:"hostname"`
	Port        int      `json:"port"`
	Proto       string   `json:"proto"`
	IPv4        []string `json:"ipv4,omitempty"`
	IPv6        []string `json:"ipv6,omitempty"`
	TTL         uint32   `json:"ttl,omitempty"`
	TXT         []string `json:"txt,omitempty"`
	Banner      []string `json:"banner,omitempty"`
}

func Scan(ctx context.Context, cfg Config) ([]Asset, []string, error) {
	resolver, err := zeroconf.NewResolver(nil)
	if err != nil {
		return nil, nil, fmt.Errorf("create resolver: %w", err)
	}

	serviceTypes := discoverServiceTypes(ctx, resolver)
	if len(serviceTypes) == 0 {
		serviceTypes = append(serviceTypes, fallbackServiceTypes...)
	}

	entries, err := browseServices(ctx, resolver, serviceTypes)
	if err != nil {
		return nil, nil, err
	}

	assets := normalizeEntries(entries, cfg)
	if len(assets) == 0 {
		return nil, serviceTypes, nil
	}

	if !cfg.NoProbe {
		probeCtx, cancel := context.WithTimeout(ctx, cfg.Timeout/2)
		defer cancel()
		enrichAssets(probeCtx, assets)
	}

	sortAssets(assets)
	sort.Strings(serviceTypes)
	return assets, serviceTypes, nil
}

func discoverServiceTypes(ctx context.Context, resolver *zeroconf.Resolver) []string {
	entries := make(chan *zeroconf.ServiceEntry, 32)
	var wg sync.WaitGroup
	set := make(map[string]struct{})
	var mu sync.Mutex

	wg.Add(1)
	go func() {
		defer wg.Done()
		for entry := range entries {
			name := strings.TrimSuffix(strings.TrimSpace(entry.Instance), ".")
			if name == "" {
				continue
			}
			mu.Lock()
			set[name] = struct{}{}
			mu.Unlock()
		}
	}()

	browseCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_ = resolver.Browse(browseCtx, "_services._dns-sd._udp", "local.", entries)
	wg.Wait()

	services := make([]string, 0, len(set))
	for name := range set {
		services = append(services, name)
	}
	if len(services) == 0 {
		return nil
	}
	sort.Strings(services)
	return services
}

func browseServices(ctx context.Context, resolver *zeroconf.Resolver, serviceTypes []string) ([]*zeroconf.ServiceEntry, error) {
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		errMu   sync.Mutex
		all     []*zeroconf.ServiceEntry
		scanErr error
	)

	for _, serviceType := range serviceTypes {
		serviceType := serviceType
		wg.Add(1)
		go func() {
			defer wg.Done()
			entries := make(chan *zeroconf.ServiceEntry, 32)
			var readerWG sync.WaitGroup
			readerWG.Add(1)
			go func() {
				defer readerWG.Done()
				for entry := range entries {
					copyEntry := *entry
					copyEntry.Text = append([]string(nil), entry.Text...)
					copyEntry.AddrIPv4 = append([]net.IP(nil), entry.AddrIPv4...)
					copyEntry.AddrIPv6 = append([]net.IP(nil), entry.AddrIPv6...)

					mu.Lock()
					all = append(all, &copyEntry)
					mu.Unlock()
				}
			}()

			browseCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			if err := resolver.Browse(browseCtx, serviceType, "local.", entries); err != nil {
				errMu.Lock()
				scanErr = errors.Join(scanErr, fmt.Errorf("browse %s: %w", serviceType, err))
				errMu.Unlock()
				return
			}
			readerWG.Wait()
		}()
	}

	wg.Wait()
	return all, scanErr
}

func normalizeEntries(entries []*zeroconf.ServiceEntry, cfg Config) []Asset {
	assets := make([]Asset, 0, len(entries))
	seen := make(map[string]int)

	for _, entry := range entries {
		if entry == nil {
			continue
		}
		if entry.Port != 0 && !containsPort(cfg.Ports, entry.Port) {
			continue
		}

		ipv4 := collectIPs(entry.AddrIPv4, cfg.Filters)
		ipv6 := collectIPs(entry.AddrIPv6, cfg.Filters)
		if len(ipv4) == 0 && len(ipv6) == 0 {
			continue
		}

		asset := Asset{
			ServiceType: strings.TrimSuffix(strings.TrimPrefix(entry.Service, "_"), "."),
			ServiceName: strings.Trim(strings.TrimSuffix(entry.Service, ".")+":"+entry.Instance, ":"),
			Name:        entry.Instance,
			Hostname:    strings.TrimSuffix(entry.HostName, "."),
			Port:        entry.Port,
			Proto:       serviceProto(entry.Service),
			IPv4:        ipv4,
			IPv6:        ipv6,
			TTL:         entry.TTL,
			TXT:         normalizeTXT(entry.Text),
		}
		asset.Banner = append(asset.Banner, asset.TXT...)

		key := strings.Join([]string{
			asset.Name,
			asset.Hostname,
			fmt.Sprint(asset.Port),
			strings.Join(asset.IPv4, ","),
			strings.Join(asset.IPv6, ","),
			asset.ServiceType,
		}, "|")

		if idx, ok := seen[key]; ok {
			assets[idx] = mergeAsset(assets[idx], asset)
			continue
		}
		seen[key] = len(assets)
		assets = append(assets, asset)
	}

	return assets
}

func collectIPs(in []net.IP, filters []TargetFilter) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]struct{})
	for _, ip := range in {
		if len(filters) > 0 && !containsIP(filters, ip) {
			continue
		}
		text := ip.String()
		if _, ok := seen[text]; ok {
			continue
		}
		seen[text] = struct{}{}
		out = append(out, text)
	}
	sort.Strings(out)
	return out
}

func normalizeTXT(txt []string) []string {
	if len(txt) == 0 {
		return nil
	}
	out := make([]string, 0, len(txt))
	seen := make(map[string]struct{})
	for _, item := range txt {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	sort.Strings(out)
	return out
}

func mergeAsset(dst, src Asset) Asset {
	dst.TXT = appendUnique(dst.TXT, src.TXT...)
	dst.Banner = appendUnique(dst.Banner, src.Banner...)
	dst.IPv4 = appendUnique(dst.IPv4, src.IPv4...)
	dst.IPv6 = appendUnique(dst.IPv6, src.IPv6...)
	if dst.TTL == 0 {
		dst.TTL = src.TTL
	}
	sort.Strings(dst.TXT)
	sort.Strings(dst.Banner)
	sort.Strings(dst.IPv4)
	sort.Strings(dst.IPv6)
	return dst
}

func appendUnique(base []string, values ...string) []string {
	seen := make(map[string]struct{}, len(base))
	for _, item := range base {
		seen[item] = struct{}{}
	}
	for _, item := range values {
		if _, ok := seen[item]; ok {
			continue
		}
		seen[item] = struct{}{}
		base = append(base, item)
	}
	return base
}

func serviceProto(service string) string {
	switch {
	case strings.Contains(service, "._udp"):
		return "udp"
	default:
		return "tcp"
	}
}

func sortAssets(assets []Asset) {
	sort.Slice(assets, func(i, j int) bool {
		if assets[i].Port != assets[j].Port {
			return assets[i].Port < assets[j].Port
		}
		if assets[i].ServiceType != assets[j].ServiceType {
			return assets[i].ServiceType < assets[j].ServiceType
		}
		if assets[i].Hostname != assets[j].Hostname {
			return assets[i].Hostname < assets[j].Hostname
		}
		return assets[i].Name < assets[j].Name
	})
}
