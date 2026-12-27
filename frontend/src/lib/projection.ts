/** The overview map's projection: how far up the page a latitude sits.
 *
 *  The whole world is drawn flat, a degree the same each way. Street tiles are
 *  Mercator, where a degree of latitude grows towards the poles. Zooming in goes
 *  from the one to the other a little at a time, so nothing jumps. */

const RAD = Math.PI / 180
/** Zoom at which it starts to turn into Mercator, and is all the way there. */
const FROM = 2, TO = 16

const share = (zoom: number) =>
  Math.min(1, Math.max(0, Math.log(zoom / FROM) / Math.log(TO / FROM)))

const mercator = (lat: number) =>
  Math.log(Math.tan(Math.PI / 4 + Math.max(-85, Math.min(85, lat)) * RAD / 2)) / RAD

/** What a degree of longitude is worth beside one of latitude, in Mercator. */
export const acrossAt = (lat: number) => Math.cos(lat * RAD)

/** Degrees up the page from the equator. */
export function flat(lat: number, zoom: number): number {
  const m = share(zoom)
  return m ? (1 - m) * lat + m * mercator(lat) : lat
}

/** The latitude that sits there. */
export function unflat(up: number, zoom: number): number {
  if (!share(zoom)) return up
  // `flat` only ever rises, so halving always finds it.
  let low = -85, high = 85
  for (let i = 0; i < 60; i++) {
    const mid = (low + high) / 2
    if (flat(mid, zoom) < up) low = mid; else high = mid
  }
  return (low + high) / 2
}
