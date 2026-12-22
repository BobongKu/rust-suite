Rust Suite · Desktop UI preview
Copyright (c) 2026 Rust Suite Contributors
AGPL-3.0-or-later

Desktop sources and dependency lockfile
https://github.com/BobongKu/rust-suite/tree/v0.5.0/desktop/web

Preview source, sample data and build script
https://github.com/BobongKu/rust-suite/tree/gh-pages/preview-source

License and credits
https://github.com/BobongKu/rust-suite/blob/main/LICENSE
https://github.com/BobongKu/rust-suite/blob/main/NOTICE

Rebuild with Node.js 22 or later from the v0.5.0 desktop source checkout
1. Run npm ci --prefix desktop/web
2. Copy the preview-source directory from gh-pages to the checkout root.
3. Run node preview-source/build.mjs
4. Serve the reported dist directory at /demo/ alongside /preview-source/.

This is a web build of the desktop React UI. The preview starts with a
temporary project and synthetic records. The desktop service is absent.
The build script stages a copy under target/ and does not change the app.
The project menu links back to the product site and this source notice.
The Mobile view uses in-memory Android devices and system images. No SDK,
network access or actual device is involved. Reload to reset the sample devices.
Local preferences and projects saved in preview mode stay in browser storage.
The embedded version uses the built-in dark palette with a translucent background
and synchronizes the selected view with the parent page on the same origin.

Landing page artwork
The 3D emblem is defined in emblem.js and rendered with Three.js 0.180.0.
From the Pages checkout, with three and esbuild installed locally, run
npx esbuild preview-source/emblem.js --bundle --format=esm --minify --target=es2020 --legal-comments=eof --outfile=assets/emblem.js
The static first frame in assets/emblem.webp is used when WebGL 2 is unavailable.
