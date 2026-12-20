import { chromium } from "@playwright/test";
import { readFileSync, writeFileSync, copyFileSync } from "node:fs";
import { geoEquirectangular, geoPath } from "d3-geo";
import { feature } from "topojson-client";
const geo = JSON.parse(
  readFileSync("node_modules/world-atlas/countries-110m.json"),
);
const d = geoPath(
  geoEquirectangular()
    .translate([180, 90])
    .scale(180 / Math.PI),
).digits(1)(feature(geo, geo.objects.land));
const dest = "../custom_components/ha_sentinel/";
writeFileSync(
  dest + "www/world.svg",
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 360 180"><path fill="#668ea9" d="' +
    d +
    '"/></svg>',
);
const browser = await chromium.launch({
  channel: process.env.BROWSER_CHANNEL || undefined,
});
const page = await browser.newPage();
for (const size of [128, 256]) {
  await page.setViewportSize({ width: size, height: size });
  await page.setContent(
    "<style>body{margin:0} svg{width:100%}</style>" +
      readFileSync("public/shield.svg"),
  );
  await page.screenshot({
    path: dest + "brand/icon" + (size === 256 ? "@2x" : "") + ".png",
    omitBackground: true,
  });
}
copyFileSync(dest + "brand/icon.png", "icon.png");
await browser.close();
