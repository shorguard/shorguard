// Renders hack/og/og.html to site/og.png (1280x640), the image for the
// repository's social preview and the landing page's og:image.
// Usage: node hack/og/render.js   (needs Playwright with Chromium installed)
const path = require('path');
const { chromium } = require('playwright');

(async () => {
  const root = path.resolve(__dirname, '..', '..');
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1280, height: 640 } });
  await page.goto('file://' + path.join(root, 'hack/og/og.html'));
  await page.screenshot({ path: path.join(root, 'site/og.png') });
  await browser.close();
})();
