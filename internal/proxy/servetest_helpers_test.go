package proxy

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/ethosagent/warden/internal/config"
)

// serveProxy starts p.Serve on pre-bound listeners and registers a
// cleanup that stops it and fails the test if Serve returned an error.
//
// Readiness is deterministic, not polled: each listener a mode needs is bound
// here (127.0.0.1:0) and injected through Config.Listener /
// Config.Transparent*Listener, the same seam the invariant harness uses, and
// p.Addr() / the transparent addresses are published before this returns. The
// kernel backlog holds a client's connection until Serve's accept loops start,
// so a test may dial as soon as serveProxy returns. A listener the test already
// injected (via New's Config) is kept as is.
//
// It mutates p's own copy of the config, so call it after New and before any
// client traffic. Serve's error is never swallowed: an early exit or a non-nil
// return fails the test.
func serveProxy(t testing.TB, p *Proxy) {
	t.Helper()
	// bind honours the address the test configured (a wildcard bind must stay a
	// wildcard bind: the loop guard's wildcard branch depends on it) and falls
	// back to loopback port 0.
	bind := func(addr string) net.Listener {
		if addr == "" {
			addr = "127.0.0.1:0"
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("bind listener %q: %v", addr, err)
		}
		// Serve closes injected listeners on ctx-done; this is the backstop for
		// a test that fails before Serve starts.
		t.Cleanup(func() { _ = ln.Close() })
		return ln
	}
	cfg := &p.cfg
	if cfg.Mode != config.ProxyModeTransparent {
		if cfg.Listener == nil {
			cfg.Listener = bind(cfg.ListenAddr)
		}
		p.listenerMu.Lock()
		p.listener = cfg.Listener
		p.listenerMu.Unlock()
	}
	if cfg.Mode == config.ProxyModeTransparent || cfg.Mode == config.ProxyModeBoth {
		if cfg.TransparentHTTPSListener == nil {
			cfg.TransparentHTTPSListener = bind(cfg.TransparentHTTPSListen)
		}
		if cfg.TransparentHTTPListener == nil && cfg.TransparentHTTPListen != "" {
			cfg.TransparentHTTPListener = bind(cfg.TransparentHTTPListen)
		}
		p.setTransparentAddrs(cfg.TransparentHTTPSListener.Addr(), httpAddr(cfg.TransparentHTTPListener))
	}

	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() { serveErr <- p.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-serveErr:
			if err != nil {
				t.Errorf("proxy Serve: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("proxy Serve did not return after cancel")
		}
	})
}
