// Renders the brand images from their HTML sources (needs Playwright with
// Chromium installed):
//   hack/og/og.html     -> site/og.png      1280x640 social preview / og:image
//   hack/og/avatar.html -> site/avatar.png  512x512 GitHub org avatar
// Both use the crest in site/crest.svg, the one logo everywhere.
// Usage: node hack/og/render.js
const path = require('path');
const { chromium } = require('playwright');

const jobs = [
  ['hack/og/og.html', 'site/og.png', 1280, 640],
  ['hack/og/avatar.html', 'site/avatar.png', 512, 512],
];

(async () => {
  const root = path.resolve(__dirname, '..', '..');
  const browser = await chromium.launch();
  for (const [src, out, width, height] of jobs) {
    const page = await browser.newPage({ viewport: { width, height } });
    await page.goto('file://' + path.join(root, src));
    await page.screenshot({ path: path.join(root, out) });
    await page.close();
  }
  await browser.close();
})();
