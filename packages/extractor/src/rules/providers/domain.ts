export function matchesDomain(from: string, domains: readonly string[]): boolean {
  const angleMatch = /<([^<>@\s]+@[^<>@\s]+)>/.exec(from);
  const addr = (angleMatch ? angleMatch[1] : from).trim().toLowerCase();
  const at = addr.lastIndexOf("@");
  if (at === -1) return false;
  const domain = addr.slice(at + 1);
  return domains.some((d) => domain === d || domain.endsWith(`.${d}`));
}

export function matchCodeInSources(
  patterns: readonly RegExp[],
  ...sources: readonly string[]
): string | null {
  for (const source of sources) {
    if (!source) continue;
    for (const pattern of patterns) {
      const match = pattern.exec(source);
      if (match?.[1]) return match[1];
    }
  }
  return null;
}
