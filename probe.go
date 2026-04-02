package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

func enrichAssets(ctx context.Context, assets []Asset) {
	var wg sync.WaitGroup
	for i := range assets {
		if len(assets[i].IPv4) == 0 && len(assets[i].IPv6) == 0 {
			continue
		}
		if assets[i].Proto != "tcp" {
			continue
		}

		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			assets[idx].Banner = appendUnique(assets[idx].Banner, probeAsset(ctx, assets[idx])...)
		}(i)
	}
	wg.Wait()
}

func probeAsset(ctx context.Context, asset Asset) []string {
	host := firstHost(asset)
	if host == "" {
		return nil
	}

	banners := append([]string(nil), asset.TXT...)
	if isHTTPService(asset) {
		banners = appendUnique(banners, probeHTTP(ctx, host, asset.Port, inferScheme(asset), asset)...)
	}
	if shouldProbeTLS(asset) {
		banners = appendUnique(banners, probeTLS(ctx, host, asset.Port)...)
	}
	banners = appendUnique(banners, probeSocketBanner(ctx, host, asset.Port)...)
	return banners
}

func firstHost(asset Asset) string {
	if len(asset.IPv4) > 0 {
		return asset.IPv4[0]
	}
	if len(asset.IPv6) > 0 {
		return asset.IPv6[0]
	}
	return ""
}

func isHTTPService(asset Asset) bool {
	name := strings.ToLower(asset.ServiceType)
	return strings.Contains(name, "http") || hasTXTKey(asset.TXT, "path")
}

func shouldProbeTLS(asset Asset) bool {
	if inferScheme(asset) == "https" {
		return true
	}
	switch asset.Port {
	case 443, 8443, 9443:
		return true
	default:
		return false
	}
}

func inferScheme(asset Asset) string {
	name := strings.ToLower(asset.ServiceType)
	if strings.Contains(name, "https") {
		return "https"
	}
	if value := extractTXTValue(asset.TXT, "accessType"); value != "" {
		value = strings.TrimSpace(strings.Split(value, ",")[0])
		if strings.EqualFold(value, "https") {
			return "https"
		}
	}
	if asset.Port == 443 || asset.Port == 8443 || asset.Port == 9443 {
		return "https"
	}
	return "http"
}

func probeHTTP(ctx context.Context, host string, port int, scheme string, asset Asset) []string {
	path := extractTXTValue(asset.TXT, "path")
	if path == "" {
		path = "/"
	}

	url := fmt.Sprintf("%s://%s:%d%s", scheme, formatHost(host), port, path)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil
	}

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: (&net.Dialer{
			Timeout:   1200 * time.Millisecond,
			KeepAlive: 1200 * time.Millisecond,
		}).DialContext,
		ResponseHeaderTimeout: 1500 * time.Millisecond,
		DisableKeepAlives:     true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   2 * time.Second,
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	banners := []string{fmt.Sprintf("http.status=%s", resp.Status)}
	if server := strings.TrimSpace(resp.Header.Get("Server")); server != "" {
		banners = append(banners, "http.server="+server)
	}
	if poweredBy := strings.TrimSpace(resp.Header.Get("X-Powered-By")); poweredBy != "" {
		banners = append(banners, "http.powered_by="+poweredBy)
	}

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if title := extractHTMLTitle(string(body)); title != "" {
		banners = append(banners, "http.title="+title)
	}
	return banners
}

func probeTLS(ctx context.Context, host string, port int) []string {
	dialer := &net.Dialer{Timeout: 1500 * time.Millisecond}
	conn, err := tls.DialWithDialer(dialer, "tcp", fmt.Sprintf("%s:%d", formatHost(host), port), &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         host,
	})
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil
	}
	cert := state.PeerCertificates[0]
	out := []string{
		"tls.version=" + tlsVersion(state.Version),
		"tls.subject=" + cert.Subject.String(),
	}
	if cert.Issuer.String() != "" {
		out = append(out, "tls.issuer="+cert.Issuer.String())
	}
	if len(cert.DNSNames) > 0 {
		out = append(out, "tls.san="+strings.Join(cert.DNSNames, ","))
	}
	_ = ctx
	return out
}

func probeSocketBanner(ctx context.Context, host string, port int) []string {
	conn, err := (&net.Dialer{Timeout: 1200 * time.Millisecond}).DialContext(ctx, "tcp", fmt.Sprintf("%s:%d", formatHost(host), port))
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(1200 * time.Millisecond))

	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil && !isTimeout(err) {
		return nil
	}
	line = strings.TrimSpace(line)
	if line == "" || len(line) > 240 {
		return nil
	}
	return []string{"socket.banner=" + line}
}

func formatHost(host string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

func extractTXTValue(txt []string, key string) string {
	prefix := strings.ToLower(key) + "="
	for _, item := range txt {
		if strings.HasPrefix(strings.ToLower(item), prefix) {
			return item[len(prefix):]
		}
	}
	return ""
}

func hasTXTKey(txt []string, key string) bool {
	return extractTXTValue(txt, key) != ""
}

func extractHTMLTitle(body string) string {
	lower := strings.ToLower(body)
	start := strings.Index(lower, "<title>")
	end := strings.Index(lower, "</title>")
	if start == -1 || end == -1 || end <= start+7 {
		return ""
	}
	title := strings.TrimSpace(body[start+7 : end])
	title = strings.Join(strings.Fields(title), " ")
	if len(title) > 200 {
		title = title[:200]
	}
	return title
}

func tlsVersion(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS1.0"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS13:
		return "TLS1.3"
	default:
		return fmt.Sprintf("0x%x", v)
	}
}

func isTimeout(err error) bool {
	if err == nil {
		return false
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		return true
	}
	return false
}
