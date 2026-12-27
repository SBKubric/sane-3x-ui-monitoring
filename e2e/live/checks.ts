// Pinned release v1.9.1. /admin/api/settings/check separately runs the
// actual mon-server's CheckContract; it is not replaced by this check.
export function checkContract(header: string | undefined, body: unknown): void {
  if (header !== '3' || body !== 3) {
    throw new Error(`panel v1.9.1: X-Mon-Contract=${header}, state.contract=${body}; expected 3`);
  }
}

export type Key = { inboundKind: string; inboundId: number; monClientId: string; path: string };
export type Target = Key & { state: string; since: number; retired: boolean };
export type Transition = Key & { kind: string; from: string; to: string; ts: number };

export function currentTransition(
  key: Key, targets: Target[], events: Transition[], from: string, to: string, after: number,
): Transition | undefined {
  const matches = (row: Key) => row.inboundId === key.inboundId && row.inboundKind === key.inboundKind
    && row.monClientId === key.monClientId && row.path === key.path;
  const target = targets.find(matches);
  if (!target || target.retired || target.state !== to || !(target.since > after)) return;
  // Ingest persists event.ts as mon_targets.since; the two API reads can
  // temporarily straddle a poll. Do not accept an unrelated feed entry.
  return events.find(e => matches(e) && e.kind === 'target' && e.from === from
    && e.to === to && e.ts === target.since);
}
