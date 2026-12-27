package chainhealth

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestChainIsolation(t *testing.T) {
	a := Chain{ID: chainA, MonitorID: monA, DesiredRevision: "9007199254740993", EffectiveRevision: "9007199254740993"}
	b := Chain{ID: chainB, MonitorID: monB, DesiredRevision: a.DesiredRevision, EffectiveRevision: a.EffectiveRevision}
	ma := mon(a, true, ProbeOK, at("00:01:40"))
	mb := mon(b, true, ProbeOK, at("00:01:20"))
	mb.Samples = append(mb.Samples, ma.Samples[0]) // Same local target ID, wrong chain.
	mb.Samples[1].Result = ConfirmedFailure
	wm := fixtureWindow()
	m := Measurements{Regions: []RegionSample{{SampleScope{b.ID, b.EffectiveRevision, at("00:01:50")}, "FI", true}}}
	baseline, err := Aggregate(wm, []Chain{a, b}, []MonitorSnapshot{ma, mb}, m)
	if err != nil || len(baseline) != 2 || baseline[0].Health != Up || baseline[1].Health != Up {
		t.Fatalf("bad healthy control: %+v, %v", baseline, err)
	}
	for _, tc := range []struct {
		name   string
		alter  func(*MonitorSnapshot)
		want   Health
		reason Reason
	}{
		{"route failure", func(m *MonitorSnapshot) { m.Samples[0].Result = ConfirmedFailure }, Down, ConfirmedFailure},
		{"mon-server outage", func(m *MonitorSnapshot) { m.Available = false }, Stale, MonitorUnavailable},
		{"unsupported local contract", func(m *MonitorSnapshot) { m.Contract = 4 }, Unknown, UntrustedSample},
		{"unbound mon-server", func(m *MonitorSnapshot) { m.MonitorID = monB }, Unknown, MonitorUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := mon(a, true, ProbeOK, at("00:01:40"))
			tc.alter(&changed)
			got, err := Aggregate(wm, []Chain{b, a}, []MonitorSnapshot{mb, changed}, m)
			if err != nil || len(got) != 2 || got[0].ChainID != a.ID || got[0].Health != tc.want || got[0].Reason != tc.reason {
				t.Fatalf("unexpected A projection: %+v, %v", got, err)
			}
			if !reflect.DeepEqual(got[1], baseline[1]) {
				t.Errorf("B changed after A's %s: got %+v, want %+v", tc.name, got[1], baseline[1])
			}
		})
	}

	// The requested authorization scope contains only B, even when A is present.
	got, err := Aggregate(wm, []Chain{b}, []MonitorSnapshot{ma, mb, ma}, m)
	if err != nil || !reflect.DeepEqual(got, baseline[1:]) {
		t.Fatalf("projection crossed authorized scope: %+v, %v", got, err)
	}
}

func TestRejectsUntrustedProjection(t *testing.T) {
	const marker = "secret-fixture@topology.invalid"
	a := Chain{ID: chainA, MonitorID: monA, DesiredRevision: "8", EffectiveRevision: "7"}
	b := Chain{ID: chainB, MonitorID: monB, DesiredRevision: "8", EffectiveRevision: "7"}
	for _, tc := range []struct {
		name string
		edit func(*Window, []Chain)
	}{
		{"invalid chain ID", func(_ *Window, c []Chain) { c[0].ID = marker }},
		{"missing local authority", func(_ *Window, c []Chain) { c[0].MonitorID = "" }},
		{"legacy config hash is not a revision", func(_ *Window, c []Chain) { c[0].EffectiveRevision = "9f2c1a7b3e5d4c60" }},
		{"noncanonical desired revision", func(_ *Window, c []Chain) { c[0].DesiredRevision = "08" }},
		{"edge address cannot stand in for UUID", func(_ *Window, c []Chain) { c[0].ActiveEdgeID = marker }},
		{"duplicate chain row", func(_ *Window, c []Chain) { c[0].ID = c[1].ID }},
		{"shared mon-server binding", func(_ *Window, c []Chain) { c[0].MonitorID = c[1].MonitorID }},
		{"missing time", func(w *Window, _ []Chain) { w.AsOf = time.Time{} }},
		{"future freshness cutoff", func(w *Window, _ []Chain) { w.CapacityFreshFrom = w.AsOf.Add(time.Nanosecond) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, chains := fixtureWindow(), []Chain{a, b}
			tc.edit(&w, chains)
			got, err := Aggregate(w, chains, []MonitorSnapshot{mon(b, true, ProbeOK, at("00:01:01"))}, Measurements{})
			if got != nil || !errors.Is(err, ErrUntrustedSnapshot) || strings.Contains(err.Error(), marker) {
				t.Fatalf("cannot safely build projection: %+v, %v", got, err)
			}
		})
	}
}

func TestRouteEvidenceFailClosed(t *testing.T) {
	c := Chain{ID: chainA, MonitorID: monA, DesiredRevision: "8", EffectiveRevision: "7"}
	for _, tc := range []struct {
		name string
		edit func(*MonitorSnapshot) []MonitorSnapshot
		want Reason
	}{
		{"v2", func(m *MonitorSnapshot) []MonitorSnapshot { m.Contract = 2; return []MonitorSnapshot{*m} }, UntrustedSample},
		{"duplicate authority snapshots", func(m *MonitorSnapshot) []MonitorSnapshot { return []MonitorSnapshot{*m, *m, *m} }, UntrustedSample},
		{"no authority snapshot", func(_ *MonitorSnapshot) []MonitorSnapshot { return nil }, MonitorUnavailable},
		{"unknown route kind", func(m *MonitorSnapshot) []MonitorSnapshot {
			m.Samples[0].Kind = "diagnostic.internal.invalid"
			return []MonitorSnapshot{*m}
		}, UntrustedSample},
		{"legacy/raw result", func(m *MonitorSnapshot) []MonitorSnapshot {
			m.Samples[0].Result = "private-diagnostic.invalid"
			return []MonitorSnapshot{*m}
		}, UntrustedSample},
		{"conflicting trusted verdict at same instant", func(m *MonitorSnapshot) []MonitorSnapshot {
			other := m.Samples[0]
			other.Result = ProbeOK
			m.Samples = append(m.Samples, other, m.Samples[0])
			return []MonitorSnapshot{*m}
		}, UntrustedSample},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := mon(c, true, ConfirmedFailure, at("00:01:40"))
			m.Samples[0].LocalTargetID = "private-target.invalid"
			got, err := Aggregate(fixtureWindow(), []Chain{c}, tc.edit(&m), Measurements{})
			if err != nil || len(got) != 1 || got[0].Health != Unknown || got[0].Reason != tc.want || got[0].ObservedAt != nil {
				t.Fatalf("unsupported evidence was not isolated: %+v, %v", got, err)
			}
			wire, err := json.Marshal(got[0])
			if err != nil || strings.Contains(string(wire), ".invalid") || strings.Contains(string(wire), monA) {
				t.Fatalf("internal details were not redacted: %s (%v)", wire, err)
			}
		})
	}
	for _, kind := range []RouteKind{Diagnostic, Derived, UnverifiedCycle, AgentConnectivity, ProcessState} {
		t.Run(string(kind), func(t *testing.T) {
			m := mon(c, true, ConfirmedFailure, at("00:01:40"))
			m.Samples[0].Kind = kind
			got, err := Aggregate(fixtureWindow(), []Chain{c}, []MonitorSnapshot{m}, Measurements{})
			if err != nil || len(got) != 1 || got[0].Health != Unknown || got[0].Reason != NoSample || got[0].ObservedAt != nil {
				t.Fatalf("local telemetry became service evidence: %+v, %v", got, err)
			}
		})
	}
}

func TestMeasurementsRejectUnsupportedInputsWithoutChangingHealth(t *testing.T) {
	c := Chain{ID: chainA, MonitorID: monA, DesiredRevision: "8", EffectiveRevision: "7"}
	for _, tc := range []struct {
		name string
		edit func(*RegionSample, *CapacitySample)
		want Reason
	}{
		{"unverified labels and measurement", func(r *RegionSample, c *CapacitySample) { r.VerifiedEgress, c.VerifiedMeasurement = false, false }, UntrustedSample},
		{"external address and incomplete measurement", func(r *RegionSample, c *CapacitySample) { r.Country, c.Capacity.DownBps = "192.0.2.1", "" }, UntrustedSample},
		{"noncanonical values", func(r *RegionSample, c *CapacitySample) { r.Country, c.Capacity.UpBps = "fi", "+10" }, UntrustedSample},
		{"future times", func(r *RegionSample, c *CapacitySample) {
			r.ObservedAt, c.ObservedAt = at("00:02:00.000000001"), at("00:02:01")
		}, UntrustedSample},
		{"other chain", func(r *RegionSample, c *CapacitySample) { r.ChainID, c.ChainID = chainB, chainB }, NoSample},
		{"old effective revision", func(r *RegionSample, c *CapacitySample) { r.EffectiveRevision, c.EffectiveRevision = "6", "6" }, NoSample},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := SampleScope{c.ID, c.EffectiveRevision, at("00:01:20")}
			region := RegionSample{scope, "FI", true}
			capacity := CapacitySample{scope, Capacity{"10", "20"}, true}
			tc.edit(&region, &capacity)
			m := Measurements{Regions: []RegionSample{region}, Capacities: []CapacitySample{capacity}}
			got, err := Aggregate(fixtureWindow(), []Chain{c}, []MonitorSnapshot{mon(c, true, ProbeOK, at("00:01:40"))}, m)
			if err != nil || len(got) != 1 || got[0].Health != Up || got[0].Reason != ProbeOK {
				t.Fatalf("measurement changed valid route evidence: %+v, %v", got, err)
			}
			wantRegion := Observation[string]{Reason: ptr(tc.want)}
			wantCapacity := Observation[Capacity]{Reason: ptr(tc.want)}
			if !reflect.DeepEqual(got[0].VerifiedRegion, wantRegion) || !reflect.DeepEqual(got[0].CapacityObserved, wantCapacity) {
				t.Errorf("unsupported measurements were not filtered: %+v", got[0])
			}
		})
	}
}

func TestMeasurementWindowsAreIndependent(t *testing.T) {
	c := Chain{ID: chainA, MonitorID: monA, DesiredRevision: "8", EffectiveRevision: "7"}
	scope := SampleScope{c.ID, c.EffectiveRevision, at("00:00:30")}
	capacity := Capacity{"0", "18446744073709551616"}
	m := Measurements{
		Regions: []RegionSample{
			{scope, "FI", true},
			{SampleScope{c.ID, c.EffectiveRevision, at("00:00:29.999999999")}, "NO", true},
			{SampleScope{c.ID, c.EffectiveRevision, at("00:01:00")}, "SE", false},
		},
		Capacities: []CapacitySample{{scope, capacity, true}},
	}
	w := fixtureWindow()
	// The same instant is fresh for capacity, yet one nanosecond stale for egress.
	w.RegionFreshFrom = w.CapacityFreshFrom.Add(time.Nanosecond)
	got, err := Aggregate(w, []Chain{c}, []MonitorSnapshot{mon(c, true, "", time.Time{})}, m)
	if err != nil || len(got) != 1 || got[0].Health != Unknown || got[0].Reason != NoSample {
		t.Fatalf("measurement substituted for route proof: %+v, %v", got, err)
	}
	wantRegion := Observation[string]{ObservedAt: ptr(scope.ObservedAt), Reason: ptr(StaleSample)}
	wantCapacity := Observation[Capacity]{Value: ptr(capacity), ObservedAt: ptr(scope.ObservedAt)}
	if !reflect.DeepEqual(got[0].VerifiedRegion, wantRegion) || !reflect.DeepEqual(got[0].CapacityObserved, wantCapacity) {
		t.Errorf("wrong measurement windows or selected values: %+v", got[0])
	}
}
