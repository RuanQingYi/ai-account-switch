import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const coreSrc = path.join(root, 'packages', 'core', 'src');

// Pre-packed npm tarballs omit workspace source directories and already ship dist/.
if (!fs.existsSync(coreSrc)) {
  process.exit(0);
}

// Skip redundant rebuild if both runtime bundles already exist during local dev installs,
// unless invoked inside npm's git-install temp directory where dist/ is absent.
const cliBin = path.join(root, 'packages', 'cli', 'dist', 'bin.js');
const webIndex = path.join(root, 'packages', 'web', 'dist', 'index.html');
if (fs.existsSync(cliBin) && fs.existsSync(webIndex) && !process.env.ACCSW_FORCE_PREPARE) {
  process.exit(0);
}

const npmExec = process.env.npm_execpath;
let res;
if (npmExec && fs.existsSync(npmExec)) {
  res = spawnSync(process.execPath, [npmExec, 'run', 'build'], {
    cwd: root,
    stdio: 'inherit',
  });
} else {
  const npmBin = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  res = spawnSync(npmBin, ['run', 'build'], {
    cwd: root,
    stdio: 'inherit',
    shell: process.platform === 'win32',
  });
}

if (res.error) {
  console.error(res.error);
  process.exit(1);
}
process.exit(res.status ?? 0);
