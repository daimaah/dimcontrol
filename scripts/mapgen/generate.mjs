// Generates app/ui/src/lib/world-map.json: SVG path strings + visual
// centroids for every country, plus an ISO2 lookup. Run from this folder:
//   node generate.mjs
// Sources (devDependencies + one CDN fetch):
//   world-atlas countries-110m.json (topojson) -> GeoJSON via topojson-client
//   d3-geo for projection (equirectangular) and path/centroid computation
//   ISO-3166 table from lukes/ISO-3166-Countries-with-Regional-Codes (CC0-ish
//   public domain data set) for the iso2 <-> numeric-id mapping.

import * as topojson from "topojson-client";
import { geoEquirectangular, geoPath } from "d3-geo";
import { readFileSync, writeFileSync } from "node:fs";

const WIDTH = 1000;
const HEIGHT = 500;

const topo = JSON.parse(
  readFileSync(new URL("./node_modules/world-atlas/countries-110m.json", import.meta.url))
);
const features = topojson.feature(topo, topo.objects.countries).features;

const isoTable = JSON.parse(
  readFileSync(new URL("./iso-3166.json", import.meta.url))
);
const numericToIso2 = new Map(
  isoTable.map((r) => [String(r["country-code"]), r["alpha-2"]])
);

const projection = geoEquirectangular()
  .scale(WIDTH / (2 * Math.PI))
  .translate([WIDTH / 2, HEIGHT / 2]);
const pathGen = geoPath(projection);

function roundPath(path) {
  // Round every coordinate to 1 decimal; cuts the JSON size ~3x.
  return path.replace(/-?\d+\.\d+/g, (n) => {
    const v = Math.round(parseFloat(n) * 10) / 10;
    return String(v);
  });
}

const countries = [];
for (const f of features) {
  const path = roundPath(pathGen(f));
  if (!path) continue;
  const [cx, cy] = pathGen.centroid(f);
  const iso2 = numericToIso2.get(String(f.id)) ?? null;
  countries.push({
    id: f.id,
    iso2,
    name: f.properties.name,
    path,
    cx: Math.round(cx * 10) / 10,
    cy: Math.round(cy * 10) / 10,
  });
}

const out = { width: WIDTH, height: HEIGHT, countries };
const target = new URL("../../app/ui/src/lib/world-map.json", import.meta.url);
writeFileSync(target, JSON.stringify(out));
console.log(
  `wrote ${target.pathname} — ${countries.length} countries, ${Math.round(
    JSON.stringify(out).length / 1024
  )} KB`
);
