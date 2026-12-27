package chainhealth

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func at(hms string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, "2026-12-24T"+hms+"Z")
	if err != nil {
		panic(err)
	}
	return t
}

func fixtureWindow() Window {
	return Window{at("00:02:00"), at("00:01:00"), at("00:00:30"), at("00:00:30")}
}

func mon(c Chain, available bool, result Reason, t time.Time) MonitorSnapshot {
	m := MonitorSnapshot{ChainID: c.ID, MonitorID: c.MonitorID, Contract: 3, Available: available}
	if result != "" {
		m.Samples = []RouteSample{{SampleScope: SampleScope{c.ID, c.EffectiveRevision, t}, Kind: ServiceRoute,
			TrustedVantage: true, Result: result, LocalTargetID: "7"}}
	}
	return m
}

func assertJSON(t *testing.T, value any, want json.RawMessage) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var gotJSON, wantJSON any
	if err := json.Unmarshal(data, &gotJSON); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(want, &wantJSON); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotJSON, wantJSON) {
		t.Errorf("unexpected projection\ngot  %s\nwant %s", data, want)
	}
}

func TestCHHealthSummaryWire(t *testing.T) {
	var fixture struct {
		ContractVersion, Schema string
		Cases                   []struct{ Name, Wire, Reject string }
	}
	readFixture(t, "health", &fixture)
	if fixture.ContractVersion != "1.0.0" || fixture.Schema != "HealthPage" {
		t.Fatal("unexpected CH health fixture")
	}
	a := Chain{ID: chainA, MonitorID: monA, DesiredRevision: "9007199254740995", EffectiveRevision: "9007199254740993", ActiveEdgeID: "d0000000-0000-4000-8000-000000000003"}
	b := Chain{ID: chainB, MonitorID: monB, DesiredRevision: "9007199254740993", EffectiveRevision: "9007199254740993", ActiveEdgeID: "d0000000-0000-4000-8000-000000000004"}
	noEffective := Chain{ID: chainA, MonitorID: monA, DesiredRevision: "1"}
	offline := Chain{ID: chainB, MonitorID: monB, DesiredRevision: "2", EffectiveRevision: "1"}
	partial := Chain{ID: chainA, MonitorID: monA, DesiredRevision: "1", EffectiveRevision: "1"}
	capacity := Capacity{UpBps: "100000000", DownBps: "200000000"}
	inputs := map[string]struct {
		chains       []Chain
		monitors     []MonitorSnapshot
		measurements Measurements
	}{
		"A confirmed down; B up with independently measured capacity and verified egress": {
			[]Chain{b, a}, []MonitorSnapshot{mon(a, true, ConfirmedFailure, at("00:01:00")), mon(b, true, ProbeOK, at("00:01:20"))},
			Measurements{
				Regions: []RegionSample{
					{SampleScope{a.ID, a.EffectiveRevision, at("00:01:00")}, "FI", false},
					{SampleScope{b.ID, b.EffectiveRevision, at("00:00:59.123456789")}, "FI", true},
				},
				Capacities: []CapacitySample{{SampleScope{b.ID, b.EffectiveRevision, at("00:00:53")}, capacity, true}},
			},
		},
		"No trusted evidence is unknown; monitor silence after trusted observation is stale": {
			[]Chain{noEffective, offline}, []MonitorSnapshot{mon(noEffective, true, "", time.Time{}), mon(offline, false, ProbeOK, at("00:01:00"))},
			Measurements{Capacities: []CapacitySample{{SampleScope{offline.ID, offline.EffectiveRevision, at("00:00:00")}, capacity, true}}},
		},
		"Fresh partial health without egress or capacity claim": {
			[]Chain{partial}, []MonitorSnapshot{mon(partial, true, PartialFailure, at("00:01:00"))}, Measurements{},
		},
		"Authorized query may return an empty page": {nil, []MonitorSnapshot{mon(a, true, ConfirmedFailure, at("00:01:00"))}, Measurements{}},
	}
	for _, tc := range fixture.Cases {
		if tc.Reject != "" {
			// These are wire decoder cases; Aggregate consumes only typed input.
			continue
		}
		t.Run(tc.Name, func(t *testing.T) {
			input, ok := inputs[tc.Name]
			if !ok {
				t.Fatal("missing synthetic input for this fixture")
			}
			delete(inputs, tc.Name)
			var page struct {
				AsOf  time.Time
				Items json.RawMessage
			}
			if err := json.Unmarshal([]byte(tc.Wire), &page); err != nil {
				t.Fatal(err)
			}
			w := fixtureWindow()
			if !w.AsOf.Equal(page.AsOf) {
				t.Fatal("test window does not match fixture asOf")
			}
			got, err := Aggregate(w, input.chains, input.monitors, input.measurements)
			if err != nil {
				t.Fatal(err)
			}
			assertJSON(t, got, page.Items)
		})
	}
	if len(inputs) != 0 {
		t.Fatal("expected fixture cases were not run")
	}
}

func TestCHEffectiveHealth(t *testing.T) {
	var fixture struct {
		ContractVersion                                 string
		WithoutEffectiveRevision, WithEffectiveRevision json.RawMessage
		OneFieldPoisons                                 []struct {
			Name, Field string
			Value       json.RawMessage
		}
	}
	readFixture(t, "effective-health", &fixture)
	if fixture.ContractVersion != "1.0.0" || len(fixture.OneFieldPoisons) != 5 {
		t.Fatal("unexpected CH effective-health fixture")
	}
	w := fixtureWindow()
	w.RegionFreshFrom = at("00:00:00")
	c := Chain{ID: chainA, MonitorID: monA, DesiredRevision: "8", EffectiveRevision: "7", ActiveEdgeID: "d0000000-0000-4000-8000-000000000009"}
	measurements := Measurements{
		Regions:    []RegionSample{{SampleScope{c.ID, "7", at("00:00:00")}, "FI", true}},
		Capacities: []CapacitySample{{SampleScope{c.ID, "7", at("00:01:00")}, Capacity{"100000000", "200000000"}, true}},
	}
	check := func(t *testing.T, w Window, c Chain, available bool, m Measurements, want json.RawMessage) {
		t.Helper()
		got, err := Aggregate(w, []Chain{c}, []MonitorSnapshot{mon(c, available, "", time.Time{})}, m)
		if err != nil || len(got) != 1 {
			t.Fatalf("Aggregate: %v, want one row, got %d", err, len(got))
		}
		assertJSON(t, got[0], want)
	}
	t.Run("independent measurements survive monitor outage", func(t *testing.T) {
		check(t, w, c, false, measurements, fixture.WithEffectiveRevision)
	})
	c.EffectiveRevision, c.ActiveEdgeID = "", ""
	check(t, w, c, true, Measurements{}, fixture.WithoutEffectiveRevision)
	for _, poison := range fixture.OneFieldPoisons {
		t.Run(poison.Name, func(t *testing.T) {
			window, input := w, c
			var m Measurements
			decode := func(into any) {
				t.Helper()
				if err := json.Unmarshal(poison.Value, into); err != nil {
					t.Fatal(err)
				}
			}
			switch poison.Field {
			case "activeEdgeId":
				decode(&input.ActiveEdgeID)
			case "verifiedRegion":
				var o Observation[string]
				decode(&o)
				value := nullable(o.Value)
				if o.Value == nil {
					value = "FI" // Retained source value, expired in the projection.
					window.RegionFreshFrom = at("00:00:30")
				}
				m.Regions = []RegionSample{{SampleScope{c.ID, "7", *o.ObservedAt}, value, true}}
			case "capacityObserved":
				var o Observation[Capacity]
				decode(&o)
				value := measurements.Capacities[0].Capacity
				if o.Value != nil {
					value = *o.Value
				}
				m.Capacities = []CapacitySample{{SampleScope{c.ID, "7", *o.ObservedAt}, value, true}}
			default:
				t.Fatal("unsupported fixture field")
			}
			check(t, window, input, true, m, fixture.WithoutEffectiveRevision)
		})
	}
}
