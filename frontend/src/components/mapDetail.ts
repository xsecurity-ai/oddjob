/** What the map shows once zoomed in. A chunk of its own, loaded then.
 *  Natural Earth (public domain): borders via world-atlas, state lines and
 *  cities simplified from the 1:10m sets. */
import { feature, mesh } from 'topojson-client'
import type { Topology, GeometryCollection } from 'topojson-specification'
import atlas from 'world-atlas/countries-50m.json'
import states from '../assets/geo/states.json'
import cities from '../assets/geo/cities.json'

/** A line or ring as flat [lon, lat, ...], with the box around it. */
export interface Path { at: number[]; box: [number, number, number, number] }
export interface City { name: string; lat: number; lon: number; capital: boolean; rank: number }

function boxed(at: number[]): Path {
  const box: Path['box'] = [Infinity, Infinity, -Infinity, -Infinity]
  for (let i = 0; i < at.length; i += 2) {
    box[0] = Math.min(box[0], at[i]); box[1] = Math.min(box[1], at[i + 1])
    box[2] = Math.max(box[2], at[i]); box[3] = Math.max(box[3], at[i + 1])
  }
  return { at, box }
}

/** Longitudes carried past the date line rather than jumping back. */
function unwrapped(points: number[][]): number[] {
  let last = points[0][0]
  return points.flatMap(([lon, lat]) => {
    last = lon + Math.round((last - lon) / 360) * 360
    return [last, lat]
  })
}

const topo = atlas as unknown as Topology<{
  countries: GeometryCollection; land: GeometryCollection }>

export const LAND: Path[] = feature(topo, topo.objects.land).features.flatMap((f) => {
  const g = f.geometry
  const polys = g.type === 'Polygon' ? [g.coordinates]
    : g.type === 'MultiPolygon' ? g.coordinates : []
  return polys.flatMap((p) => p.map((ring) => boxed(unwrapped(ring))))
})
export const BORDERS: Path[] = mesh(topo, topo.objects.countries, (a, b) => a !== b)
  .coordinates.map((line) => boxed(unwrapped(line)))
export const STATES: Path[] = (states as number[][]).map(boxed)
export const CITIES: City[] = (cities as [string, number, number, number, number][])
  .map(([name, lat, lon, capital, rank]) => ({ name, lat, lon, capital: !!capital, rank }))
