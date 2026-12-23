// The rules whose servers the user has unfolded on the dashboard, by their sections. Every rule begins
// folded; what was unfolded stays so in this browser. A browser that keeps nothing (a private window,
// a full store) only forgets it.
const KEY = 'podkop-dashboard-open';

export function readOpenRules(): string[] {
  try {
    const kept: unknown = JSON.parse(localStorage.getItem(KEY) ?? '[]');
    return Array.isArray(kept)
      ? kept.filter((rule): rule is string => typeof rule === 'string')
      : [];
  } catch {
    return [];
  }
}

export function keepOpenRules(rules: string[]) {
  try {
    localStorage.setItem(KEY, JSON.stringify(rules));
  } catch {
    // nothing is kept: the rules are folded at the next visit
  }
}
