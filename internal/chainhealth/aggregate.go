// Package chainhealth projects synthetic, already scoped observations into
// read-only CH v1 chain summaries. It does not authenticate readers or sources,
// resolve topology, interact with mon-server, or build a paginated response.
package chainhealth

import (
	"errors"
	"regexp"
	"sort"
	"time"
)

const monitoringContract = 3 // Local panel contract, not the CH version.

// ErrUntrustedSnapshot means the authorized projection itself cannot be built.
// This fixed diagnostic intentionally omits input values.
var ErrUntrustedSnapshot = errors.New("untrusted chain health snapshot")

// Window is the evaluation time and the inclusive lower bound for each signal.
// All bounds are required and must be no later than AsOf.
type Window struct {
	AsOf, RouteFreshFrom, RegionFreshFrom, CapacityFreshFrom time.Time
}

// Chain is supplied by the caller from independently authorized, verified
// metadata. MonitorID is an opaque binding to this chain's sole mon-server,
// never a credential. Empty EffectiveRevision and ActiveEdgeID represent null.
type Chain struct {
	ID, MonitorID, DesiredRevision, EffectiveRevision, ActiveEdgeID string
}

// MonitorSnapshot is a synthetic read from a bound mon-server. If unavailable,
// Samples can contain only previously retained observations; they cannot be
// current proof of service health. Contract is the source's local contract.
type MonitorSnapshot struct {
	ChainID, MonitorID string
	Contract           int
	Available          bool
	Samples            []RouteSample
}

// SampleScope identifies the effective route and the source observation time.
// The aggregator compares revisions as exact canonical strings within a chain.
type SampleScope struct {
	ChainID, EffectiveRevision string
	ObservedAt                 time.Time
}

// RouteKind distinguishes service-route verdicts from local telemetry.
type RouteKind string

const (
	ServiceRoute      RouteKind = "SERVICE_ROUTE"
	Diagnostic        RouteKind = "DIAGNOSTIC"
	Derived           RouteKind = "DERIVED"
	UnverifiedCycle   RouteKind = "UNVERIFIED_CYCLE"
	AgentConnectivity RouteKind = "AGENT_CONNECTIVITY"
	ProcessState      RouteKind = "PROCESS_STATE"
)

// RouteSample is a normalized verdict, not a local target transition or a raw
// probe. ServiceRoute is reserved for evidence for the effective service route,
// not direct/inner diagnostics or a substitute standby path. TrustedVantage
// conveys prior source/vantage verification; a target ID is local and is
// deliberately not consulted for scoping, ordering or output.
type RouteSample struct {
	SampleScope
	Kind           RouteKind
	TrustedVantage bool
	Result         Reason // Only ProbeOK, PartialFailure or ConfirmedFailure.
	LocalTargetID  string
}

// Measurements are separate observations that are not certified by route health.
type Measurements struct {
	Regions    []RegionSample
	Capacities []CapacitySample
}

// RegionSample represents verification of a public egress country, not a host label.
type RegionSample struct {
	SampleScope
	Country        string
	VerifiedEgress bool
}

// CapacitySample represents a verified, complete client-direction measurement.
type CapacitySample struct {
	SampleScope
	Capacity            Capacity
	VerifiedMeasurement bool
}

// Health and Reason are the closed CH vocabularies used by Summary.
type Health string
type Reason string

const (
	Up       Health = "UP"
	Degraded Health = "DEGRADED"
	Down     Health = "DOWN"
	Unknown  Health = "UNKNOWN"
	Stale    Health = "STALE"

	ProbeOK            Reason = "PROBE_OK"
	PartialFailure     Reason = "PARTIAL_FAILURE"
	ConfirmedFailure   Reason = "CONFIRMED_FAILURE"
	NoSample           Reason = "NO_SAMPLE"
	UntrustedSample    Reason = "UNTRUSTED_SAMPLE"
	StaleSample        Reason = "STALE_SAMPLE"
	MonitorUnavailable Reason = "MONITOR_UNAVAILABLE"
)

// Capacity is measured bits/s encoded as exact unsigned decimal strings.
type Capacity struct {
	UpBps   string `json:"upBps"`
	DownBps string `json:"downBps"`
}

// Observation is a CH measurement. A stale observation retains only its time.
type Observation[T any] struct {
	Value      *T         `json:"value"`
	ObservedAt *time.Time `json:"observedAt"`
	Reason     *Reason    `json:"reason"`
}

// Summary is the closed, admin-only CH HealthSummary projection. Only the
// effective edge's node UUID may be exposed; no local identifiers are emitted.
type Summary struct {
	ChainID           string                `json:"chainId"`
	Scope             string                `json:"scope"`
	Health            Health                `json:"health"`
	ObservedAt        *time.Time            `json:"observedAt"`
	Reason            Reason                `json:"reason"`
	VerifiedRegion    Observation[string]   `json:"verifiedRegion"`
	CapacityObserved  Observation[Capacity] `json:"capacityObserved"`
	ActiveEdgeID      *string               `json:"activeEdgeId"`
	DesiredRevision   string                `json:"desiredRevision"`
	EffectiveRevision *string               `json:"effectiveRevision"`
}

var (
	uuid    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	decimal = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)
)

// Aggregate produces one row per authorized chain, sorted by chain ID. A
// successful empty authorization set yields an empty slice; the caller must
// not substitute that set for an authorization or trusted-snapshot failure.
// Invalid authorization metadata or clocks fail the projection. Untrusted or
// missing evidence affects only its own chain, never produces a fleet verdict,
// and cannot contribute to an UP, DEGRADED or DOWN decision.
func Aggregate(w Window, authorized []Chain, monitors []MonitorSnapshot, measurements Measurements) ([]Summary, error) {
	if !validTime(w.AsOf) {
		return nil, ErrUntrustedSnapshot
	}
	for _, cutoff := range []time.Time{w.RouteFreshFrom, w.RegionFreshFrom, w.CapacityFreshFrom} {
		if !validTime(cutoff) || cutoff.After(w.AsOf) {
			return nil, ErrUntrustedSnapshot
		}
	}

	chains := make(map[string]Chain, len(authorized))
	monitorIDs := make(map[string]bool, len(authorized))
	for _, c := range authorized {
		if !uuid.MatchString(c.ID) || c.MonitorID == "" || !decimal.MatchString(c.DesiredRevision) ||
			(c.EffectiveRevision != "" && (!decimal.MatchString(c.EffectiveRevision) ||
				(c.ActiveEdgeID != "" && !uuid.MatchString(c.ActiveEdgeID)))) {
			return nil, ErrUntrustedSnapshot
		}
		if _, duplicate := chains[c.ID]; duplicate || monitorIDs[c.MonitorID] {
			return nil, ErrUntrustedSnapshot
		}
		chains[c.ID] = c
		monitorIDs[c.MonitorID] = true
	}

	// Only the explicitly bound mon-server can contribute. Two snapshots for
	// the same binding are ambiguous, not two votes about a chain.
	bound := make(map[string]*MonitorSnapshot, len(chains))
	for i := range monitors {
		m := &monitors[i]
		if c, ok := chains[m.ChainID]; !ok || c.MonitorID != m.MonitorID {
			continue
		}
		if _, duplicate := bound[m.ChainID]; duplicate {
			bound[m.ChainID] = nil
		} else {
			bound[m.ChainID] = m
		}
	}

	regions := make(map[string]latest[string])
	for _, s := range measurements.Regions {
		recordMeasurement(regions, chains, w.AsOf, s.SampleScope, s.Country, s.VerifiedEgress && countryCode(s.Country))
	}
	capacities := make(map[string]latest[Capacity])
	for _, s := range measurements.Capacities {
		valid := decimal.MatchString(s.Capacity.UpBps) && decimal.MatchString(s.Capacity.DownBps)
		recordMeasurement(capacities, chains, w.AsOf, s.SampleScope, s.Capacity, s.VerifiedMeasurement && valid)
	}

	rows := make([]Summary, 0, len(chains))
	for _, c := range authorized {
		row := Summary{
			ChainID: c.ID, Scope: "CHAIN", DesiredRevision: c.DesiredRevision,
			Health: Unknown, Reason: NoSample,
			VerifiedRegion:   regions[c.ID].observation(w.RegionFreshFrom),
			CapacityObserved: capacities[c.ID].observation(w.CapacityFreshFrom),
		}
		if c.EffectiveRevision != "" {
			row.EffectiveRevision = ptr(c.EffectiveRevision)
			if c.ActiveEdgeID != "" {
				row.ActiveEdgeID = ptr(c.ActiveEdgeID)
			}
		}
		m, present := bound[c.ID]
		projectRoute(w, c, m, present, &row)
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ChainID < rows[j].ChainID })
	return rows, nil
}

func validTime(t time.Time) bool {
	year := t.UTC().Year()
	return !t.IsZero() && year >= 1 && year <= 9999
}

func ptr[T any](v T) *T { return &v }
