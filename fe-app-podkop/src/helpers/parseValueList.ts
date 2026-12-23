// commentStart is where the comment of a line of a text list begins, its length without one: "//", but
// not the two slashes of an address ("https://"), as the backend reads it (plan.parseItems).
export function commentStart(line: string): number {
  for (let from = 0; ; ) {
    const at = line.indexOf('//', from);
    if (at < 0) return line.length;
    if (at === 0 || line[at - 1] !== ':') return at;
    from = at + 2;
  }
}

export function parseValueList(value: string): string[] {
  return value
    .split(/\n/) // Split to array by newline separator
    .map((line) => line.slice(0, commentStart(line))) // Remove comments
    .join(' ') // Build clean string
    .split(/[,\s]+/) // Split to array by comma and space
    .map((s) => s.trim()) // Remove extra spaces
    .filter(Boolean); // Leave nonempty items
}
