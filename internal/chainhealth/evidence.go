package chainhealth

import "time"

// latest keeps only the newest trusted observation. Conflicting values at the
// same instant are ambiguous; arrival order cannot pick a winner.
type latest[T comparable] struct {
	at        time.Time
	value     T
	conflict  bool
	untrusted bool
}

func (l *latest[T]) add(at time.Time, value T) {
	switch {
	case l.at.IsZero() || at.After(l.at):
		l.at, l.value, l.conflict = at.UTC(), value, false
	case at.Equal(l.at) && value != l.value:
		l.conflict = true
	}
}

func (l latest[T]) missingReason() Reason {
	if l.untrusted || l.conflict {
		return UntrustedSample
	}
	return NoSample
}

func (l latest[T]) observation(freshFrom time.Time) Observation[T] {
	switch {
	case l.at.IsZero() || l.conflict:
		return Observation[T]{Reason: ptr(l.missingReason())}
	case l.at.Before(freshFrom):
		return Observation[T]{ObservedAt: ptr(l.at), Reason: ptr(StaleSample)}
	default:
		return Observation[T]{Value: ptr(l.value), ObservedAt: ptr(l.at)}
	}
}

func recordMeasurement[T comparable](index map[string]latest[T], chains map[string]Chain, asOf time.Time, s SampleScope, value T, verified bool) {
	if c, ok := chains[s.ChainID]; !ok || !s.matches(c) {
		return
	}
	l := index[s.ChainID]
	if verified && s.validAt(asOf) {
		l.add(s.ObservedAt, value)
	} else {
		l.untrusted = true
	}
	index[s.ChainID] = l
}

func countryCode(s string) bool {
	// This verifies the CH shape only; the upstream source verifies egress.
	return len(s) == 2 && s[0] >= 'A' && s[0] <= 'Z' && s[1] >= 'A' && s[1] <= 'Z'
}

func (s SampleScope) matches(c Chain) bool {
	return c.EffectiveRevision != "" && s.ChainID == c.ID && s.EffectiveRevision == c.EffectiveRevision
}

func (s SampleScope) validAt(asOf time.Time) bool {
	return validTime(s.ObservedAt) && !s.ObservedAt.After(asOf)
}

func routeHealth(result Reason) Health {
	switch result {
	case ProbeOK:
		return Up
	case PartialFailure:
		return Degraded
	case ConfirmedFailure:
		return Down
	default:
		return Unknown
	}
}

func projectRoute(w Window, c Chain, monitor *MonitorSnapshot, present bool, row *Summary) {
	switch {
	case !present:
		row.Reason = MonitorUnavailable
		return
	case monitor == nil || monitor.Contract != monitoringContract:
		row.Reason = UntrustedSample
		return
	}

	var l latest[Reason]
	for _, s := range monitor.Samples {
		if !s.matches(c) {
			continue
		}
		switch s.Kind {
		case ServiceRoute:
			if s.TrustedVantage && s.validAt(w.AsOf) && routeHealth(s.Result) != Unknown {
				l.add(s.ObservedAt, s.Result)
			} else {
				l.untrusted = true
			}
		case Diagnostic, Derived, UnverifiedCycle, AgentConnectivity, ProcessState:
			// These stay local and cannot establish the effective route's health.
		default:
			l.untrusted = true
		}
	}

	if !monitor.Available {
		row.Reason = MonitorUnavailable
		if !l.at.IsZero() && !l.conflict {
			row.Health, row.ObservedAt = Stale, ptr(l.at)
		}
		return
	}
	if l.at.IsZero() || l.conflict {
		row.Reason = l.missingReason()
		return
	}

	row.ObservedAt = ptr(l.at)
	if l.at.Before(w.RouteFreshFrom) {
		row.Health, row.Reason = Stale, StaleSample
	} else {
		row.Health, row.Reason = routeHealth(l.value), l.value
	}
}
