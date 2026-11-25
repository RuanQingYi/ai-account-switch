import { execFile, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { AccswError, type SwitchImpact, atomicWriteFile, ensurePrivateDir, getSessionsDir } from '@accsw/core';

const execFileAsync = promisify(execFile);

export type DaemonOutcome =
  | 'not_running'
  | 'reloaded'
  | 'deferred'
  | 'restarted'
  | 'restart_required'
  | 'reload_failed';

export function getCodexControlSocketPath(codexHome: string): string {
  return path.join(codexHome, 'app-server-control', 'app-server-control.sock');
}

export async function resolveCodexExecutable(codexHome: string): Promise<string | null> {
  const binName = process.platform === 'win32' ? 'codext.exe' : 'codext';
  const fallbackName = process.platform === 'win32' ? 'codex.exe' : 'codex';

  const managedCandidates = [
    path.join(codexHome, 'accounts', 'codext-cli', `codex-${platformCacheName()}-package`, 'bin', binName),
    path.join(codexHome, 'packages', 'app-server-daemon', 'current', 'bin', fallbackName),
  ];
  for (const c of managedCandidates) {
    if (fs.existsSync(c)) return c;
  }

  const pathEnv = process.env.PATH ?? '';
  const sep = process.platform === 'win32' ? ';' : ':';
  for (const name of [binName, fallbackName]) {
    for (const dir of pathEnv.split(sep)) {
      if (!dir) continue;
      const full = path.join(dir, name);
      if (fs.existsSync(full)) return full;
    }
  }
  return null;
}

function platformCacheName(): string {
  if (process.platform === 'win32') return 'windows';
  if (process.platform === 'darwin') return 'macos';
  return 'linux';
}

function looksReloadUnsupported(stderr: string): boolean {
  return (
    stderr.includes('does not implement account/reload') ||
    stderr.includes('unrecognized subcommand') ||
    stderr.includes("wasn't recognized") ||
    stderr.includes("wasn't expected")
  );
}

export async function coordinateCodexDaemon(opts: {
  codexHome: string;
  restartDaemon?: boolean;
  executableOverride?: string;
}): Promise<{ outcome: DaemonOutcome; impact: SwitchImpact; warning?: string }> {
  const sock = getCodexControlSocketPath(opts.codexHome);
  if (!fs.existsSync(sock)) {
    return { outcome: 'not_running', impact: 'restart_cli' };
  }

  const exe = opts.executableOverride ?? (await resolveCodexExecutable(opts.codexHome));
  if (!exe) {
    return {
      outcome: 'restart_required',
      impact: 'restart_cli',
      warning: 'Codex daemon socket exists, but codex/codext binary was not found on PATH.',
    };
  }

  const env = { ...process.env, CODEX_HOME: opts.codexHome };
  try {
    const { stdout } = await execFileAsync(exe, ['app-server', 'daemon', 'reload-auth'], {
      env,
      timeout: 10_000,
    });
    if (stdout.includes('skipped the auth reload')) {
      return { outcome: 'deferred', impact: 'hot' };
    }
    return { outcome: 'reloaded', impact: 'hot' };
  } catch (err: unknown) {
    const stderr = String((err as { stderr?: string })?.stderr ?? '');
    if (!looksReloadUnsupported(stderr)) {
      return {
        outcome: 'reload_failed',
        impact: 'restart_cli',
        warning: `Codex daemon reload-auth failed: ${stderr.trim() || 'unknown error'}`,
      };
    }
  }

  if (opts.restartDaemon === false) {
    return {
      outcome: 'restart_required',
      impact: 'restart_cli',
      warning: 'Running Codex daemon does not support codext account/reload; restart it to apply.',
    };
  }

  try {
    await execFileAsync(exe, ['app-server', 'daemon', 'restart'], { env, timeout: 30_000 });
    return { outcome: 'restarted', impact: 'hot' };
  } catch {
    return {
      outcome: 'restart_required',
      impact: 'restart_cli',
      warning: 'Failed to restart Codex daemon; restart Codex manually (or use codext for hot-reload).',
    };
  }
}

export async function launchCodexSession(opts: {
  home: string;
  accountId: string;
  authRaw: string;
  args: string[];
  codexHomeDefault: string;
  executable?: string;
}): Promise<number> {
  const safeId = opts.accountId.replace(/[^a-zA-Z0-9._-]/g, '_');
  const sessionHome = path.join(getSessionsDir(opts.home), 'codex', safeId);
  await ensurePrivateDir(sessionHome);
  await atomicWriteFile(path.join(sessionHome, 'auth.json'), opts.authRaw, 0o600);

  const defaultConfigToml = path.join(opts.codexHomeDefault, 'config.toml');
  const sessionConfigToml = path.join(sessionHome, 'config.toml');
  if (fs.existsSync(defaultConfigToml) && !fs.existsSync(sessionConfigToml)) {
    await fs.promises.copyFile(defaultConfigToml, sessionConfigToml).catch(() => {});
  }

  const exe = opts.executable ?? (await resolveCodexExecutable(opts.codexHomeDefault)) ?? 'codex';
  return await new Promise<number>((resolve, reject) => {
    const child = spawn(exe, opts.args, {
      stdio: 'inherit',
      env: { ...process.env, CODEX_HOME: sessionHome },
    });
    child.on('error', reject);
    child.on('close', (code) => resolve(code ?? 0));
  });
}

export function detectCodexAppBinary(overridePath?: string): string | null {
  const candidates: string[] = [];
  if (overridePath?.trim()) candidates.push(path.resolve(overridePath.trim()));
  if (process.env.CODEX_APP_PATH?.trim()) {
    candidates.push(path.resolve(process.env.CODEX_APP_PATH.trim()));
  }

  if (process.platform === 'win32') {
    const localAppData = process.env.LOCALAPPDATA ?? path.join(os.homedir(), 'AppData', 'Local');
    const programFiles = process.env.ProgramFiles ?? 'C:\\Program Files';
    candidates.push(
      path.join(localAppData, 'Programs', 'Codex', 'Codex.exe'),
      path.join(localAppData, 'Codex', 'Codex.exe'),
      path.join(programFiles, 'Codex', 'Codex.exe'),
    );
  } else if (process.platform === 'darwin') {
    candidates.push(
      '/Applications/Codex.app',
      path.join(os.homedir(), 'Applications', 'Codex.app'),
    );
  } else {
    candidates.push('/usr/bin/codex-app', '/opt/Codex/codex');
  }

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

export async function launchCodexApp(opts: {
  codexHome: string;
  codexCliPath?: string;
  appPath?: string;
  dryRun?: boolean;
  args?: string[];
}): Promise<{ launched: boolean; appPath: string; codexCliPath: string; codexHome: string }> {
  const codexCliPath = opts.codexCliPath?.trim()
    ? path.resolve(opts.codexCliPath.trim())
    : await resolveCodexExecutable(opts.codexHome);
  if (!codexCliPath || !fs.existsSync(codexCliPath)) {
    throw new AccswError(
      'dependency_missing',
      'Could not find codex/codext CLI binary to inject via CODEX_CLI_PATH.',
      { hint: 'Pass --codex-cli-path <path> or install codext/codex onto PATH.' },
    );
  }

  const appPath = detectCodexAppBinary(opts.appPath);
  if (!appPath) {
    throw new AccswError('dependency_missing', 'Codex Desktop App executable was not found.', {
      hint: 'Pass --app-path <path> or set CODEX_APP_PATH.',
    });
  }

  if (opts.dryRun) {
    return { launched: false, appPath, codexCliPath, codexHome: opts.codexHome };
  }

  const env = {
    ...process.env,
    CODEX_HOME: opts.codexHome,
    CODEX_CLI_PATH: codexCliPath,
  };

  if (process.platform === 'darwin' && appPath.endsWith('.app')) {
    const child = spawn('open', ['-n', '-a', appPath, ...(opts.args ?? [])], {
      detached: true,
      stdio: 'ignore',
      env,
    });
    child.unref();
  } else {
    const child = spawn(appPath, opts.args ?? [], {
      detached: true,
      stdio: 'ignore',
      env,
    });
    child.unref();
  }

  return { launched: true, appPath, codexCliPath, codexHome: opts.codexHome };
}
