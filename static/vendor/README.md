# Vendored front-end libraries

Served from our own static files (no CDN): the dashboard makes no third-party request, and the
file cannot change under us.

## Chart.js

- Version: **4.6.3** (MIT license, see `chart.LICENSE.md`)
- File: `chart.min.js` = `package/dist/chart.umd.min.js` of the npm package, unmodified (UMD build:
  it defines `window.Chart`).
- sha256 of `chart.min.js`: `aa7281a46b2bee72d57d87f710ff7d4e085b6c44681b0eb79556dd2513c96ea8`
- npm tarball: `npm pack chart.js@4.6.3`, sha1 `50bcd26b173fc31dda6221ca6629af58c4e29e4a`
  (matches `npm view chart.js@4.6.3 dist.shasum`).

To update: `npm pack chart.js@<version>`, extract, copy `package/dist/chart.umd.min.js` here,
then update the version and the hashes above (`sha256sum static/vendor/chart.min.js`).
