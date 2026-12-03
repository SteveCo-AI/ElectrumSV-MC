import { resolve } from 'node:path';
import { createRequire } from 'node:module';
import tailwindConfig from '../../gui/tailwind.config.js';
const require = createRequire(import.meta.url);
const tailwindcss = require(resolve('gui/node_modules/tailwindcss'));
const autoprefixer = require(resolve('gui/node_modules/autoprefixer'));
export default {
  root: 'tools/wry-receive', base: './',
  css: { postcss: { plugins: [tailwindcss({ ...tailwindConfig, content: [resolve('gui/src/**/*.{js,ts,jsx,tsx}'), resolve('tools/wry-receive/gate.tsx')] }), autoprefixer()] } },
  resolve: { alias: [
    { find: /^react$/, replacement: resolve('gui/node_modules/react') },
    { find: /^react-dom\//, replacement: resolve('gui/node_modules/react-dom') + '/' },
    { find: /^@tauri-apps\/api\//, replacement: resolve('gui/node_modules/@tauri-apps/api') + '/' },
  ] },
  build: { outDir: '/tmp/wallet-wry-receive-assets', emptyOutDir: true, rollupOptions: { output: { entryFileNames: 'gate.js', assetFileNames: 'gate.[ext]', inlineDynamicImports: true } } },
};
