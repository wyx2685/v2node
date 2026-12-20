package panel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wyx2685/v2node/conf"
)

func TestGetNodeInfoDoesNotPoisonCacheOnHTTPError(t *testing.T) {
	const validBody = `{"protocol":"vless","listen_ip":"0.0.0.0","server_port":443,"tls":0,"base_config":{"push_interval":60,"pull_interval":60}}`
	var phase atomic.Int32
	var seenIfNoneMatch string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch phase.Load() {
		case 0:
			w.Header().Set("ETag", `"v1"`)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(validBody))
		case 1:
			w.Header().Set("ETag", `"bad-gateway"`)
			w.WriteHeader(http.StatusGatewayTimeout)
			_, _ = w.Write([]byte("<html>504 Gateway Time-out</html>"))
		default:
			seenIfNoneMatch = r.Header.Get("If-None-Match")
			w.Header().Set("ETag", `"v1"`)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(validBody))
		}
	}))
	defer srv.Close()

	c, err := New(&conf.NodeConfig{
		APIHost: srv.URL,
		NodeID:  1,
		Key:     "test-token",
		Timeout: 5,
	})
	if err != nil {
		t.Fatalf("New client failed: %v", err)
	}

	info, err := c.GetNodeInfo(context.Background())
	if err != nil || info == nil {
		t.Fatalf("initial GetNodeInfo expected valid node, got info=%v err=%v", info, err)
	}

	phase.Store(1)
	if info2, err := c.GetNodeInfo(context.Background()); err == nil || info2 != nil {
		t.Fatalf("expected error on 504 response, got info=%v err=%v", info2, err)
	}

	phase.Store(2)
	info3, err := c.GetNodeInfo(context.Background())
	if err != nil {
		t.Fatalf("recovery GetNodeInfo unexpected err: %v", err)
	}
	if info3 != nil {
		t.Fatalf("expected nil (no false reload) on unchanged config after 504 recovery, got %+v", info3)
	}
	if seenIfNoneMatch != `"v1"` {
		t.Fatalf("expected preserved If-None-Match %q, got %q", `"v1"`, seenIfNoneMatch)
	}
}

func TestGetNodeInfoDoesNotPoisonCacheOnInvalidPayload(t *testing.T) {
	const validBody = `{"protocol":"trojan","listen_ip":"0.0.0.0","server_port":443,"tls":0,"base_config":{"push_interval":60,"pull_interval":60}}`
	var phase atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch phase.Load() {
		case 0:
			w.Header().Set("ETag", `"v1"`)
			_, _ = w.Write([]byte(validBody))
		case 1:
			w.Header().Set("ETag", `"corrupt"`)
			_, _ = w.Write([]byte("{not-json"))
		case 2:
			w.Header().Set("ETag", `"bad-proto"`)
			_, _ = w.Write([]byte(`{"protocol":"unknown_proto"}`))
		default:
			w.Header().Set("ETag", `"v1"`)
			_, _ = w.Write([]byte(validBody))
		}
	}))
	defer srv.Close()

	c, err := New(&conf.NodeConfig{APIHost: srv.URL, NodeID: 2, Key: "k", Timeout: 5})
	if err != nil {
		t.Fatalf("New client failed: %v", err)
	}
	if info, err := c.GetNodeInfo(context.Background()); err != nil || info == nil {
		t.Fatalf("initial fetch failed: info=%v err=%v", info, err)
	}

	phase.Store(1)
	if _, err := c.GetNodeInfo(context.Background()); err == nil {
		t.Fatalf("expected error on invalid JSON")
	}

	phase.Store(2)
	if _, err := c.GetNodeInfo(context.Background()); err == nil {
		t.Fatalf("expected error on unsupported protocol")
	}

	phase.Store(3)
	info, err := c.GetNodeInfo(context.Background())
	if err != nil || info != nil {
		t.Fatalf("expected (nil, nil) on recovery with identical payload, got info=%v err=%v", info, err)
	}
}

func TestGetNodeInfoNilBaseConfigAndIntervalToTime(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"protocol":"vless","listen_ip":"0.0.0.0","server_port":443}`))
	}))
	defer srv.Close()

	c, err := New(&conf.NodeConfig{APIHost: srv.URL, NodeID: 3, Key: "k", Timeout: 5})
	if err != nil {
		t.Fatalf("New client failed: %v", err)
	}
	info, err := c.GetNodeInfo(context.Background())
	if err != nil || info == nil {
		t.Fatalf("expected valid node even with nil base_config, got info=%v err=%v", info, err)
	}

	if got := intervalToTime(nil); got != 0 {
		t.Fatalf("intervalToTime(nil) = %v, want 0", got)
	}
	if got := intervalToTime(30); got != 30*time.Second {
		t.Fatalf("intervalToTime(30) = %v, want 30s", got)
	}
	if got := intervalToTime(int64(45)); got != 45*time.Second {
		t.Fatalf("intervalToTime(int64(45)) = %v, want 45s", got)
	}
	if got := intervalToTime("60"); got != 60*time.Second {
		t.Fatalf("intervalToTime(\"60\") = %v, want 60s", got)
	}
	if got := intervalToTime(float64(90)); got != 90*time.Second {
		t.Fatalf("intervalToTime(90.0) = %v, want 90s", got)
	}
	if got := intervalToTime(struct{}{}); got != 0 {
		t.Fatalf("intervalToTime(struct{}{}) = %v, want 0", got)
	}
}

func TestGetUserListReturnsErrorOnHTTP5xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"err-etag"`)
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("<html>502 Bad Gateway</html>"))
	}))
	defer srv.Close()

	c, err := New(&conf.NodeConfig{APIHost: srv.URL, NodeID: 4, Key: "k", Timeout: 5})
	if err != nil {
		t.Fatalf("New client failed: %v", err)
	}
	c.userEtag = `"good-etag"`

	users, err := c.GetUserList(context.Background())
	if err == nil || users != nil {
		t.Fatalf("expected error on 502 response, got users=%v err=%v", users, err)
	}
	if c.userEtag != `"good-etag"` {
		t.Fatalf("expected userEtag to remain preserved, got %q", c.userEtag)
	}
}
