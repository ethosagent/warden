package proxy

import (
	"net"
	"testing"
)

// BenchmarkAdmitSource_Off and _On cost the per-connection zone resolution at
// accept (HOT-10): off is one atomic load; on is the peer-address parse plus one
// map probe per distinct prefix length, with no allocation.
func BenchmarkAdmitSource_Off(b *testing.B) {
	p := &Proxy{cfg: Config{Metrics: nopMetrics{}}}
	var conn net.Conn = fakeAddrConn{addr: &net.TCPAddr{IP: net.ParseIP("10.0.4.9"), Port: 1}}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, ok := p.admitSource(conn, "tcp", 0); !ok {
			b.Fatal("refused")
		}
	}
}

func BenchmarkAdmitSource_On(b *testing.B) {
	p := &Proxy{cfg: Config{Metrics: nopMetrics{}}}
	p.SetSourceZones(zoneMap(b,
		"10.0.0.0/8", "wide", "10.0.4.0/24", "ci-runners", "10.0.9.0/24", "data-pipeline",
		"fd00:4::/32", "v6-wide", "172.16.0.0/12", "lab"), "", false)
	var conn net.Conn = fakeAddrConn{addr: &net.TCPAddr{IP: net.ParseIP("10.0.4.9"), Port: 1}}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, ok := p.admitSource(conn, "tcp", 0); !ok {
			b.Fatal("refused")
		}
	}
}

// TestAdmitSourceDoesNotAllocate pins the hot-path claim: with logSourceIp off,
// resolving a source allocates nothing.
func TestAdmitSourceDoesNotAllocate(t *testing.T) {
	p := &Proxy{cfg: Config{Metrics: nopMetrics{}}}
	p.SetSourceZones(zoneMap(t, "10.0.0.0/8", "wide", "10.0.4.0/24", "ci-runners"), "", false)
	var conn net.Conn = fakeAddrConn{addr: &net.TCPAddr{IP: net.ParseIP("10.0.4.9"), Port: 1}}
	if n := testing.AllocsPerRun(100, func() { _, _ = p.admitSource(conn, "tcp", 0) }); n != 0 {
		t.Errorf("admitSource allocates %v per connection, want 0", n)
	}
}
