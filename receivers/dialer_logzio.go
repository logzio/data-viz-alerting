// LOGZ.IO GRAFANA CHANGE :: Shared dialer for contact point clients
// The HTTP clients that call contact point URLs dial through here, so that one destination policy applies to
// every connection they open, whatever the URL, its DNS answer or a redirect led to.

package receivers

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"syscall"
	"time"
)

// ErrDestinationNotAllowed is returned when the destination policy refuses a connection.
var ErrDestinationNotAllowed = errors.New("destination is not allowed")

// Ranges the netip predicates do not cover.
var extraDisallowedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("172.33.0.0/16"),
	// APPZ-4235: more ranges the netip predicates count as public.
	netip.MustParsePrefix("64:ff9b::/96"),  // NAT64: an IPv6 address carrying an IPv4 one, which can hide an internal address
	netip.MustParsePrefix("2002::/16"),     // 6to4: the same
	netip.MustParsePrefix("240.0.0.0/4"),   // reserved, not used on the public internet
	netip.MustParsePrefix("198.18.0.0/15"), // network benchmarking, not public
}

// anyDestinationAllowed is only switched on by tests that talk to a local server.
var anyDestinationAllowed atomic.Bool

// SharedHTTPClient is for receivers that have no HTTP client of their own.
var SharedHTTPClient = &http.Client{
	Timeout: 30 * time.Second,
	Transport: &http.Transport{
		TLSClientConfig:     &tls.Config{Renegotiation: tls.RenegotiateFreelyAsClient},
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         SharedDialContext(30 * time.Second),
		TLSHandshakeTimeout: 5 * time.Second,
	},
}

// SharedDialContext returns the DialContext that contact point HTTP transports use.
func SharedDialContext(timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout, Control: checkDestination}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, addr)
		if errors.Is(err, ErrDestinationNotAllowed) {
			// The dialer's own error carries the resolved IP; report only the address that was asked for.
			return nil, fmt.Errorf("%s: %w", addr, ErrDestinationNotAllowed)
		}
		return conn, err
	}
}

// AllowAnyDestinationForTesting lifts the destination policy until the returned func is called.
func AllowAnyDestinationForTesting() (restore func()) {
	anyDestinationAllowed.Store(true)
	return func() { anyDestinationAllowed.Store(false) }
}

func isAllowedDestination(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return false
	}
	for _, prefix := range extraDisallowedPrefixes {
		if prefix.Contains(addr) {
			return false
		}
	}
	return true
}

func checkDestination(_, address string, _ syscall.RawConn) error {
	if anyDestinationAllowed.Load() {
		return nil
	}
	addrPort, err := netip.ParseAddrPort(address)
	if err != nil || !isAllowedDestination(addrPort.Addr()) {
		return ErrDestinationNotAllowed
	}
	return nil
}
