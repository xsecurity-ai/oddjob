/** Streets and buildings, under the canvas once zoomed in close. A chunk of
 *  its own, loaded then, and the only part of the app that asks another
 *  server for anything: tiles.openfreemap.org, named in the page's security
 *  policy (backend/app/headers.py). */
import { Map as GlMap, setWorkerUrl, type StyleSpecification } from 'maplibre-gl'
import workerUrl from 'maplibre-gl/dist/maplibre-gl-worker.mjs?url'

const HOST = 'https://tiles.openfreemap.org'

// The world map's own palette, carried down to the street.
const SCREEN = '#020a1c', LAND = '#0a1a4a', EDGE = '#4a72d9', PALE = '#cfdcff'

type Layer = StyleSpecification['layers'][number]

const road = (id: string, classes: string[], color: string, from: number,
              thin: number, wide: number): Layer => ({
  id, type: 'line', source: 'omt', 'source-layer': 'transportation', minzoom: from,
  filter: ['match', ['get', 'class'], classes, true, false],
  layout: { 'line-cap': 'round', 'line-join': 'round' },
  paint: { 'line-color': color,
           'line-width': ['interpolate', ['exponential', 1.6], ['zoom'], from, thin, 18, wide] },
})

const name = (id: string, layer: string, from: number, size: number, color: string,
              more: { filter?: unknown; line?: boolean; upTo?: number } = {}): Layer => ({
  id, type: 'symbol', source: 'omt', 'source-layer': layer, minzoom: from,
  ...(more.upTo ? { maxzoom: more.upTo } : {}),
  ...(more.filter ? { filter: more.filter } : {}),
  layout: { 'text-field': ['coalesce', ['get', 'name:en'], ['get', 'name']],
            'text-font': ['Noto Sans Regular'], 'text-size': size,
            ...(more.line ? { 'symbol-placement': 'line' } : { 'text-max-width': 8 }) },
  paint: { 'text-color': color, 'text-halo-color': SCREEN, 'text-halo-width': 1.2 },
} as Layer)

const style: StyleSpecification = {
  version: 8,
  sources: { omt: { type: 'vector', url: `${HOST}/planet` } },
  glyphs: `${HOST}/fonts/{fontstack}/{range}.pbf`,
  layers: [
    { id: 'land', type: 'background', paint: { 'background-color': LAND } },
    { id: 'park', type: 'fill', source: 'omt', 'source-layer': 'park',
      paint: { 'fill-color': '#0c2a4a', 'fill-opacity': 0.6 } },
    { id: 'water', type: 'fill', source: 'omt', 'source-layer': 'water',
      paint: { 'fill-color': SCREEN, 'fill-outline-color': EDGE } },
    { id: 'river', type: 'line', source: 'omt', 'source-layer': 'waterway',
      paint: { 'line-color': SCREEN, 'line-width': 1.5 } },
    { id: 'building', type: 'fill', source: 'omt', 'source-layer': 'building', minzoom: 13,
      paint: { 'fill-color': '#1b3a9c',
               'fill-opacity': ['interpolate', ['linear'], ['zoom'], 13, 0.2, 15, 0.75] } },
    { id: 'building-edge', type: 'line', source: 'omt', 'source-layer': 'building', minzoom: 14,
      paint: { 'line-color': '#7a9cf0',
               'line-width': ['interpolate', ['linear'], ['zoom'], 14, 0.3, 17, 1.2] } },
    road('rail', ['rail', 'transit'], '#35509f', 11, 0.4, 2),
    road('path', ['path', 'track'], '#2c4796', 14, 0.4, 2),
    road('minor', ['minor', 'service'], '#3a5cbf', 12, 0.4, 8),
    road('street', ['tertiary', 'secondary'], EDGE, 9, 0.5, 12),
    road('main', ['primary', 'trunk'], '#6f93f2', 7, 0.6, 14),
    road('motorway', ['motorway'], '#9db8ff', 5, 0.8, 16),
    { id: 'state', type: 'line', source: 'omt', 'source-layer': 'boundary',
      filter: ['all', ['==', ['get', 'admin_level'], 4], ['!=', ['get', 'maritime'], 1]],
      paint: { 'line-color': 'rgba(122,156,240,0.45)', 'line-width': 0.8 } },
    { id: 'border', type: 'line', source: 'omt', 'source-layer': 'boundary',
      filter: ['all', ['==', ['get', 'admin_level'], 2], ['!=', ['get', 'maritime'], 1]],
      paint: { 'line-color': '#9db8ff', 'line-width': 1.2 } },
    name('street-name', 'transportation_name', 13, 11, '#9fb4e8', { line: true,
      filter: ['!=', ['get', 'class'], 'ferry'] }),
    name('place', 'place', 10, 11, '#9fb4e8', { upTo: 16,
      filter: ['match', ['get', 'class'], ['village', 'suburb', 'neighbourhood'], true, false] }),
    name('town', 'place', 7, 12, PALE, { upTo: 15,
      filter: ['==', ['get', 'class'], 'town'] }),
    name('city', 'place', 4, 14, '#ffffff', { upTo: 14,
      filter: ['==', ['get', 'class'], 'city'] }),
  ],
}

export interface Streets {
  /** Put this spot in the middle, `k` pixels to a degree of longitude, now. */
  look: (lon: number, lat: number, k: number) => void
  /** Whether there is a picture to show. */
  ready: () => boolean
  remove: () => void
}

/** Throws where the browser has no WebGL; the map without streets stays. */
export function streets(box: HTMLElement, changed: () => void): Streets {
  setWorkerUrl(workerUrl)
  let ready = false
  const map = new GlMap({
    container: box, style, interactive: false, attributionControl: false,
    fadeDuration: 0, renderWorldCopies: true, maxZoom: 20,
  })
  map.once('idle', () => { ready = map.isSourceLoaded('omt'); changed() })
  // Left to itself a missing tile is logged as an error for each one.
  map.on('error', () => {})
  return {
    look: (lon, lat, k) => {
      map.jumpTo({ center: [lon, lat], zoom: Math.log2(k * 360 / 512) })
      // In the same frame as the canvas over it, or the two drift apart.
      map.redraw()
    },
    ready: () => ready,
    remove: () => map.remove(),
  }
}
