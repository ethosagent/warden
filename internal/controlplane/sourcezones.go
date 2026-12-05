package controlplane

import (
	"slices"

	"github.com/ethosagent/warden/internal/config"
	"github.com/ethosagent/warden/internal/dashboard"
)

// zoneFenceServed reports whether the served settings carry a strict
// source-IP fence (identity.unmappedSource: deny).
func zoneFenceServed(w *config.SettingsWire) bool {
	return w != nil && w.Identity != nil && w.Identity.UnmappedSource == config.UnmappedSourceDeny && len(w.Identity.SourceMappings) > 0
}

// noteSourceZones logs worker_lacks_source_zones once per worker per ETag while
// a strict source-IP fence is served and the worker's caps lack
// identity/source-zones-v1: such a worker ignores the fence and admits unmapped
// sources. The line carries the proxy id only.
func (s *Server) noteSourceZones(proxyID string, caps []string) {
	if proxyID == "" || slices.Contains(caps, config.CapSourceZonesV1) {
		return
	}
	wire, etag, ok, _ := s.policy.snapshot()
	if !ok || !zoneFenceServed(wire.Settings) {
		return
	}
	s.cf.mu.Lock()
	if s.cf.loggedZones == nil || len(s.cf.loggedZones) >= maxGroupPolicyLogMarks {
		s.cf.loggedZones = make(map[string]string)
	}
	seen := s.cf.loggedZones[proxyID] == etag
	s.cf.loggedZones[proxyID] = etag
	s.cf.mu.Unlock()
	if seen {
		return
	}
	s.cfg.Logger.Warn("worker_lacks_source_zones", "proxy_id", proxyID)
}

// FlagNoSourceZones sets NoSourceZones on every online view whose caps lack
// identity/source-zones-v1 while a strict source-IP fence is served. Such a
// worker ignores the fence and admits unmapped sources.
func FlagNoSourceZones(views []dashboard.WorkerView, served *config.SettingsWire) {
	fence := zoneFenceServed(served)
	for i := range views {
		v := &views[i]
		v.NoSourceZones = fence && v.Online && !slices.Contains(v.Caps, config.CapSourceZonesV1)
	}
}
