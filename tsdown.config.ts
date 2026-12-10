import type { UserConfig } from 'tsdown';

import { defineConfig } from 'tsdown';

const config: UserConfig = defineConfig({
  entry: {
    autogate: 'src/main.ts',
  },
  outDir: 'plugin/scripts',
  format: 'esm',
  outExtensions: () => ({ js: '.mjs' }),
  platform: 'node',
  target: 'node18',
  banner: {
    js: '#!/usr/bin/env node',
  },
  dts: false,
  sourcemap: false,
  clean: false,
  fixedExtension: false,
});

export default config;
