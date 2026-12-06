import os from 'node:os';
import path from 'node:path';

export function getAccswHome(): string {
  const override = process.env.ACCSW_HOME?.trim();
  if (override) {
    return path.resolve(override);
  }
  if (process.platform === 'win32') {
    const appData = process.env.APPDATA?.trim() || path.join(os.homedir(), 'AppData', 'Roaming');
    return path.join(appData, 'accsw');
  }
  const xdg = process.env.XDG_CONFIG_HOME?.trim();
  const base = xdg && path.isAbsolute(xdg) ? xdg : path.join(os.homedir(), '.config');
  return path.join(base, 'accsw');
}

export function getRegistryPath(home = getAccswHome()): string {
  return path.join(home, 'registry.json');
}

export function getVaultDir(home = getAccswHome()): string {
  return path.join(home, 'vault');
}

export function getVaultKeyPath(home = getAccswHome()): string {
  return path.join(home, 'vault.key.dpapi');
}

export function getRawVaultKeyPath(home = getAccswHome()): string {
  return path.join(home, 'vault.key.raw');
}

export function getBackupsDir(home = getAccswHome()): string {
  return path.join(home, 'backups');
}

export function getUsageCachePath(home = getAccswHome()): string {
  return path.join(home, 'cache', 'usage.json');
}

export function getAutoSwitchStatePath(home = getAccswHome()): string {
  return path.join(home, 'autoswitch_state.json');
}

export function getSessionsDir(home = getAccswHome()): string {
  return path.join(home, 'sessions');
}

export function getDesktopSnapshotsDir(home = getAccswHome()): string {
  return path.join(home, 'desktop-snapshots');
}

export function getIdentityDir(home = getAccswHome()): string {
  return path.join(home, 'identities');
}

export function getLocksDir(home = getAccswHome()): string {
  return path.join(home, 'locks');
}
