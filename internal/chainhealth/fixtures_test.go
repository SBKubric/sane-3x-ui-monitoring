package chainhealth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

const (
	chainA = "d0000000-0000-4000-8000-000000000001"
	chainB = "d0000000-0000-4000-8000-000000000002"
	monA   = "synthetic-mon-A"
	monB   = "synthetic-mon-B"
)

func readFixture(t *testing.T, name string, into any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "ch", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, into); err != nil {
		t.Fatal(err)
	}
}

func nullable(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func TestCHEvidence(t *testing.T) {
	var fixture struct {
		ContractVersion string
		AsOf, FreshFrom time.Time
		Sources         map[string]struct {
			ChainID, EffectiveRevision, LocalTargetID string
			Kind                                      RouteKind
			Trusted                                   bool
			ObservedAt                                time.Time
			Reason                                    Reason
		}
		Cases []struct {
			Name, ChainID, DesiredRevision string
			EffectiveRevision              *string
			MonitorAvailable               bool
			Evidence                       []string
			Expected                       struct {
				Health     Health
				Reason     Reason
				ObservedAt *time.Time
			}
		}
	}
	readFixture(t, "evidence", &fixture)
	if fixture.ContractVersion != "1.0.0" || len(fixture.Cases) != 9 {
		t.Fatalf("unexpected CH evidence fixture version or coverage: %q, %d", fixture.ContractVersion, len(fixture.Cases))
	}
	ids := map[string]string{"A": chainA, "B": chainB}
	monIDs := map[string]string{"A": monA, "B": monB}
	window := Window{fixture.AsOf, fixture.FreshFrom, fixture.FreshFrom, fixture.FreshFrom}
	for _, tc := range fixture.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			effective := nullable(tc.EffectiveRevision)
			desired := tc.DesiredRevision
			if desired == "" {
				desired = effective
				if desired == "" {
					desired = "1"
				}
			}
			chain := Chain{ID: ids[tc.ChainID], MonitorID: monIDs[tc.ChainID], DesiredRevision: desired, EffectiveRevision: effective}
			mon := MonitorSnapshot{ChainID: chain.ID, MonitorID: chain.MonitorID, Contract: 3, Available: tc.MonitorAvailable}
			for _, key := range tc.Evidence {
				sample, ok := fixture.Sources[key]
				if !ok || ids[sample.ChainID] == "" {
					t.Fatalf("fixture source %q is missing or unbound", key)
				}
				mon.Samples = append(mon.Samples, RouteSample{
					SampleScope: SampleScope{ids[sample.ChainID], sample.EffectiveRevision, sample.ObservedAt},
					Kind:        sample.Kind, TrustedVantage: sample.Trusted, Result: sample.Reason, LocalTargetID: sample.LocalTargetID,
				})
			}
			// Agent status and reported applied revision are deliberately not inputs.
			got, err := Aggregate(window, []Chain{chain}, []MonitorSnapshot{mon}, Measurements{})
			if err != nil || len(got) != 1 {
				t.Fatalf("Aggregate: %v, want one row, got %d", err, len(got))
			}
			row := got[0]
			if row.Health != tc.Expected.Health || row.Reason != tc.Expected.Reason || !reflect.DeepEqual(row.ObservedAt, tc.Expected.ObservedAt) {
				t.Errorf("health/reason/time = %s/%s/%v, want %+v", row.Health, row.Reason, row.ObservedAt, tc.Expected)
			}
			if row.DesiredRevision != desired || nullable(row.EffectiveRevision) != effective {
				t.Errorf("scope revisions = %s/%v, want %s/%s", row.DesiredRevision, row.EffectiveRevision, desired, effective)
			}
		})
	}
}
