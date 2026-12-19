Rust Suite · Desktop UI preview
Copyright (c) 2026 Rust Suite Contributors
AGPL-3.0-or-later

Desktop sources and dependency lockfile
https://github.com/BobongKu/rust-suite/tree/a60ec60bcece4aeeff594989826c25ddf6cd5960/desktop/web

Preview source, sample data and build script
https://github.com/BobongKu/rust-suite/tree/gh-pages/preview-source

License and credits
https://github.com/BobongKu/rust-suite/blob/main/LICENSE
https://github.com/BobongKu/rust-suite/blob/main/NOTICE

Rebuild with Node.js 22 or later from the desktop source checkout
1. Run npm ci --prefix desktop/web
2. Copy the preview-source directory from gh-pages to the checkout root.
3. Run node preview-source/build.mjs
4. Serve the reported dist directory at /demo/ alongside /preview-source/.

This is a web build of the desktop React UI. The preview starts with a
temporary project and synthetic records. The desktop service is absent.
The build script stages a copy under target/ and does not change the app.
The project menu links back to the product site and this source notice.
Local preferences and projects saved in preview mode stay in browser storage.
