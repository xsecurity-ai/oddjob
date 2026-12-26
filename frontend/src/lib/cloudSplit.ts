/** The autoscaling split between clouds: whole percentages that always sum to
 *  100. Pure, so the bar, the number boxes and the tests share it. The
 *  largest-remainder rule is the server's (backend/app/cloudsplit.py). */

/** `total` whole units shared in proportion to `weights`. Between equal
 *  remainders, one that already has the extra unit keeps it, then the first. */
export function largestRemainder(total: number, weights: number[],
                                 have: number[] = []): number[] {
  const whole = weights.reduce((a, b) => a + b, 0)
  if (total <= 0 || whole <= 0) return weights.map(() => 0)
  const out = weights.map((w) => Math.floor((total * w) / whole))
  const rem = weights.map((w) => (total * w) % whole)
  const left = total - out.reduce((a, b) => a + b, 0)
  weights.map((_, i) => i).filter((i) => weights[i] > 0)
    .sort((a, b) => rem[b] - rem[a]
      || Number((have[b] ?? 0) > out[b]) - Number((have[a] ?? 0) > out[a])
      || a - b)
    .slice(0, left).forEach((i) => { out[i] += 1 })
  return out
}

/** Where the N-1 markers sit, 0 to 100. */
export function markers(shares: number[]): number[] {
  let at = 0
  return shares.slice(0, -1).map((s) => (at += s))
}

/** How far marker `i` can go: to its neighbours, never past them. */
export function markerRange(shares: number[], i: number): [number, number] {
  const m = markers(shares)
  return [m[i - 1] ?? 0, m[i + 1] ?? 100]
}

/** Move marker `i`. Only the two clouds beside it change. */
export function moveMarker(shares: number[], i: number, to: number): number[] {
  const [low, high] = markerRange(shares, i)
  const at = Math.min(high, Math.max(low, Math.round(to)))
  const out = [...shares]
  out[i] = at - low
  out[i + 1] = high - at
  return out
}

/** Which of the markers lying on the same spot as `i` a drag should take: the
 *  last one going right, the first going left. The others could not move. */
export function markerFor(shares: number[], i: number, direction: number): number {
  const m = markers(shares)
  const same = m.map((_, k) => k).filter((k) => m[k] === m[i])
  return direction > 0 ? same[same.length - 1] : direction < 0 ? same[0] : i
}

/** Set one share by hand; the rest divide what is left in proportion. */
export function setShare(shares: number[], i: number, value: number): number[] {
  if (shares.length === 1) return [100]
  const v = Math.min(100, Math.max(0, Math.round(value)))
  let others = shares.map((s, k) => (k === i ? 0 : s))
  if (!others.some((s) => s > 0)) others = shares.map((_, k) => (k === i ? 0 : 1))
  const rest = largestRemainder(100 - v, others)
  return shares.map((_, k) => (k === i ? v : rest[k]))
}

/** Turn clouds on or off. A new one gets an equal part, taken from the others
 *  in proportion; what one leaves goes to the others in proportion. */
export function withClouds<P extends string>(shares: Partial<Record<P, number>>,
                                             on: P[]): Partial<Record<P, number>> {
  const kept = on.filter((p) => shares[p] !== undefined)
  let list = kept.map((p) => shares[p] as number)
  if (list.length) {
    list = largestRemainder(100, list.some((s) => s > 0) ? list : list.map(() => 1))
  }
  let have = kept
  for (const p of on.filter((q) => !kept.includes(q))) {
    have = [...have, p]
    list = setShare([...list, 0], list.length, Math.round(100 / have.length))
  }
  return Object.fromEntries(on.map((p) => [p, list[have.indexOf(p)]])) as
    Partial<Record<P, number>>
}

/** "at 3 Ghosts: AWS 2, DigitalOcean 1" */
export function explainSplit(size: number, names: string[], shares: number[],
                             have: number[] = []): string {
  const n = largestRemainder(size, shares, have)
  return `at ${size} Ghost${size === 1 ? '' : 's'}: `
    + names.map((name, i) => `${name} ${n[i]}`).join(', ')
}
