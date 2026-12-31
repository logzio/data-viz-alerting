// LOGZ.IO GRAFANA CHANGE :: Shared dialer for contact point clients

package receivers

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestIsAllowedDestination(t *testing.T) {
	disallowed := []string{
		"10.1.2.3", "172.16.0.1", "172.31.255.255", "172.33.0.5", "192.168.1.1", "100.64.0.1", "100.127.255.255",
		"127.0.0.1", "169.254.169.254", "0.0.0.0", "255.255.255.255", "224.0.0.1",
		"::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1", "::ffff:10.0.0.1", "::ffff:127.0.0.1",
	}
	for _, address := range disallowed {
		require.False(t, isAllowedDestination(netip.MustParseAddr(address)), address)
	}

	allowed := []string{"8.8.8.8", "172.32.0.1", "172.34.0.1", "100.63.255.255", "100.128.0.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"}
	for _, address := range allowed {
		require.True(t, isAllowedDestination(netip.MustParseAddr(address)), address)
	}

	require.False(t, isAllowedDestination(netip.Addr{}))
}

// LOGZ.IO GRAFANA CHANGE :: APPZ-4235 - more ranges the netip predicates count as public
func TestIsAllowedDestination_ExtraRanges(t *testing.T) {
	disallowed := []string{
		// NAT64 (64:ff9b::/96): an IPv6 address carrying an IPv4 one, here 10.0.0.1 and 127.0.0.1.
		"64:ff9b::a00:1", "64:ff9b::7f00:1", "64:ff9b::808:808",
		// 6to4 (2002::/16): the same trick, here 10.0.0.1 and 169.254.169.254.
		"2002:a00:1::1", "2002:a9fe:a9fe::1",
		// Reserved (240.0.0.0/4), not used on the public internet.
		"240.0.0.1", "250.1.2.3", "255.255.255.254",
		// Network benchmarking (198.18.0.0/15), not public.
		"198.18.0.1", "198.19.255.255",
		// The same through an IPv4-mapped IPv6 address.
		"::ffff:240.0.0.1", "::ffff:198.18.0.1",
	}
	for _, address := range disallowed {
		require.False(t, isAllowedDestination(netip.MustParseAddr(address)), address)
	}

	// Next to those ranges, still public.
	allowed := []string{"198.17.255.255", "198.20.0.0", "64:ff9a::1", "64:ff9b:0:0:1::1", "2001:4860:4860::8888", "2003::1"}
	for _, address := range allowed {
		require.True(t, isAllowedDestination(netip.MustParseAddr(address)), address)
	}
}

// LOGZ.IO GRAFANA CHANGE :: End

func TestSharedDialContext(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	serverByName := strings.Replace(server.URL, "127.0.0.1", "localhost", 1)
	newClient := func() *http.Client {
		return &http.Client{Transport: &http.Transport{DialContext: SharedDialContext(5 * time.Second)}}
	}

	t.Run("a literal IP is checked", func(t *testing.T) {
		_, err := newClient().Get(server.URL) //nolint:bodyclose
		require.ErrorIs(t, err, ErrDestinationNotAllowed)
	})

	t.Run("a hostname is checked by what it resolves to, and the error does not name the IP", func(t *testing.T) {
		_, err := newClient().Get(serverByName) //nolint:bodyclose
		require.ErrorIs(t, err, ErrDestinationNotAllowed)
		require.NotContains(t, err.Error(), "127.0.0.1")
	})

	t.Run("a redirect target is checked", func(t *testing.T) {
		restore := AllowAnyDestinationForTesting()
		redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			restore()
			http.Redirect(w, r, serverByName, http.StatusFound)
		}))
		defer redirector.Close()

		_, err := newClient().Get(redirector.URL) //nolint:bodyclose
		require.ErrorIs(t, err, ErrDestinationNotAllowed)
	})

	t.Run("the test switch lifts the policy", func(t *testing.T) {
		defer AllowAnyDestinationForTesting()()
		resp, err := newClient().Get(server.URL)
		require.NoError(t, err)
		require.NoError(t, resp.Body.Close())
	})
}
