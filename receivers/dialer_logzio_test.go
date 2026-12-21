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
