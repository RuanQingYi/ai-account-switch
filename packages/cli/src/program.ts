import { spawn } from 'node:child_process';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline/promises';
import {
  ALL_PROVIDERS,
  AccswError,
  type ProviderId,
  type SwitchStrategy,
  displayAlias,
  expectedVaultFilenames,
  normalizeProviderId,
  redactSecrets,
} from '@accsw/core';
import {
  AccountSwitchManager,
  type MigrateSource,
  SharedAutoSwitchScheduler,
  fetchAgyUsage,
  getCodexHome,
  launchCodexApp,
  parseAgyCredential,
  readLiveAgyCredential,
} from '@accsw/providers';
import { startLocalServer } from '@accsw/server';
import { Command } from 'commander';
import { type ShellKind, generateCompletionScript } from './completions.js';
import {
  GLYPHS,
  emitJsonError,
  emitJsonSuccess,
  renderAgyUsageReport,
  renderAutoEvent,
  renderDoctorReport,
  renderInfoBox,
  renderMigrateReport,
  renderProviderRows,
  renderStatusOverview,
  renderSwitchResult,
  renderTable,
} from './format.js';
import { runLiveTui } from './tui/app.js';
import {
  PALETTE,
  PROVIDER_THEME,
  fg,
  gradientText,
  pill,
  rainbowDivider,
  rainbowText,
  renderBanner,
  withRainbowSpinner,
} from './ui-theme.js';

function requireProvider(raw: string): ProviderId {
  const pid = normalizeProviderId(raw);
  if (!pid) {
    throw new AccswError('usage', `Unknown provider "${raw}". Expected claude, codex, or antigravity (agy).`);
  }
  return pid;
}

async function readStdinText(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const c of process.stdin) {
    chunks.push(Buffer.from(c));
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function promptLine(question: string): Promise<string> {
  const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
  try {
    return (await rl.question(question)).trim();
  } finally {
    rl.close();
  }
}

function openBrowserUrl(url: string, appMode = false): void {
  if (process.platform === 'win32') {
    if (appMode) {
      // Try Edge/Chrome --app mode cleanly, fallback to default browser
      spawn('cmd', ['/c', 'start', '', 'msedge', `--app=${url}`], {
        detached: true,
        stdio: 'ignore',
      }).unref();
      return;
    }
    spawn('cmd', ['/c', 'start', '', url], { detached: true, stdio: 'ignore' }).unref();
    return;
  }
  const opener = process.platform === 'darwin' ? 'open' : 'xdg-open';
  spawn(opener, [url], { detached: true, stdio: 'ignore' }).unref();
}

export function buildProgram(manager = new AccountSwitchManager()): Command {
  const program = new Command();
  program
    .name('accsw')
    .description('AI Account Switch — unified manager for Claude Code, OpenAI Codex, and Antigravity')
    .version('1.2.2')
    .addHelpText(
      'beforeAll',
      () =>
        `${rainbowText('✦ AI ACCOUNT SWITCH (accsw) ✦', 0, true)}  ${fg(PALETTE.muted, 'Claude Code · Codex · Antigravity')}\n${rainbowDivider(74, 0.1)}\n`,
    );

  const wrapAction =
    <T extends unknown[]>(cmdName: string, fn: (...args: T) => Promise<void>) =>
    async (...args: T) => {
      const opts = args[args.length - 1] as { json?: boolean } | undefined;
      const isJson = Boolean(opts?.json || process.argv.includes('--json'));
      try {
        await fn(...args);
      } catch (err) {
        if (err instanceof AccswError) {
          const safeErr = new AccswError(err.code, redactSecrets(err.message), {
            hint: err.hint ? redactSecrets(err.hint) : undefined,
            candidates: err.candidates,
          });
          if (isJson) {
            emitJsonError(cmdName, safeErr);
          } else {
            process.stderr.write(`${pill('ERROR', PALETTE.err, [255, 255, 255])} ${fg(PALETTE.err, safeErr.message, { bold: true })}\n`);
            if (safeErr.hint) process.stderr.write(`  ${fg(PALETTE.cyan, 'hint:')} ${fg(PALETTE.muted, safeErr.hint)}\n`);
            if (safeErr.candidates?.length) {
              process.stderr.write(`  ${fg(PALETTE.gold, 'candidates:')}\n`);
              for (const c of safeErr.candidates) {
                process.stderr.write(`    ${fg(PALETTE.violet, GLYPHS.arrow)} ${fg(PALETTE.text, c.label)} ${fg(PALETTE.dim, `(${c.id})`)}\n`);
              }
            }
          }
        } else {
          const safeMsg = redactSecrets(err instanceof Error ? err.message : String(err));
          if (isJson) {
            emitJsonError(cmdName, new Error(safeMsg));
          } else {
            process.stderr.write(
              `${pill('ERROR', PALETTE.err, [255, 255, 255])} ${fg(PALETTE.err, safeMsg, { bold: true })}\n`,
            );
          }
        }
        process.exitCode = err instanceof AccswError && err.code === 'usage' ? 2 : 1;
      }
    };

  program
    .command('status')
    .description('Show active accounts and quota summary for Claude, Codex, and Antigravity')
    .option('--offline', 'Use local/cached data only without network API calls')
    .option('--refresh', 'Force refresh usage from APIs before printing')
    .option('--json', 'Output machine-readable JSON')
    .action(
      wrapAction('status', async (opts: { offline?: boolean; refresh?: boolean; json?: boolean }) => {
        const state = await withRainbowSpinner(
          opts.refresh ? 'Refreshing live quotas across all providers...' : 'Loading account status...',
          () =>
            manager.getState({
              refresh: Boolean(opts.refresh),
              forceRefresh: Boolean(opts.refresh),
              offline: opts.offline,
            }),
          { enabled: !opts.json },
        );
        if (opts.json) emitJsonSuccess('status', state);
        else process.stdout.write(`${renderStatusOverview(state)}\n`);
      }),
    );

  program
    .command('list [provider]')
    .alias('ls')
    .description('List managed accounts and quota windows')
    .option('--all', 'Include detailed quota groups')
    .option('--active', 'Show only active accounts')
    .option('--refresh', 'Force refresh usage from APIs bypassing cache TTL')
    .option('--offline', 'Local/cached mode (alias: --skip-api)')
    .option('--skip-api', 'Skip outbound usage API calls')
    .option('--live', 'Open interactive live TUI')
    .option('--json', 'Output machine-readable JSON')
    .action(
      wrapAction(
        'list',
        async (
          providerArg: string | undefined,
          opts: {
            all?: boolean;
            active?: boolean;
            refresh?: boolean;
            offline?: boolean;
            skipApi?: boolean;
            live?: boolean;
            json?: boolean;
          },
        ) => {
          const provider = providerArg ? requireProvider(providerArg) : undefined;
          if (opts.live) {
            if (opts.json) throw new AccswError('usage', '--live cannot be combined with --json');
            process.exitCode = await runLiveTui(manager, { initialTab: provider ?? 'all' });
            return;
          }
          const offline = opts.offline || opts.skipApi;
          const state = await withRainbowSpinner(
            offline
              ? 'Loading cached accounts...'
              : `Fetching ${provider ? provider : 'all provider'} quotas...`,
            () =>
              manager.getState({
                refresh: !offline,
                forceRefresh: Boolean(opts.refresh) && !offline,
                offline,
                provider,
              }),
            { enabled: !opts.json },
          );
          if (opts.json) {
            emitJsonSuccess('list', provider ? state.providers[provider] : state);
            return;
          }
          const list = provider ? [provider] : ALL_PROVIDERS;
          const modeLabel = offline ? pill('OFFLINE', PALETTE.warn, [24, 16, 4]) : pill('LIVE', PALETTE.ok, [8, 22, 16]);
          const parts: string[] = [
            renderBanner(
              provider ? `${state.providers[provider].displayName.toUpperCase()} ACCOUNTS` : 'AI ACCOUNT SWITCH · ACCOUNTS',
              `${opts.active ? 'active only · ' : ''}${opts.all ? 'detailed groups · ' : ''}${modeLabel}`,
              0.08,
            ),
          ];
          for (const pid of list) {
            const pState = state.providers[pid];
            const rows = opts.active ? pState.accounts.filter((r) => r.active) : pState.accounts;
            parts.push(
              renderProviderRows(rows, {
                provider: pid,
                displayName: pState.displayName,
                showAllGroups: Boolean(opts.all),
              }),
            );
            if (pState.liveDrift) {
              const driftAlert = state.alerts.find((a) => a.id === 'agy-drift');
              const detail =
                driftAlert?.detail ??
                `Active account ${pState.liveDrift.expectedEmail ?? pState.liveDrift.expectedAccountId ?? ''} does not match live ${pState.liveDrift.source ?? 'keyring'} (${pState.liveDrift.liveEmail ?? pState.liveDrift.liveAccountId ?? 'unknown'}).`;
              parts.push(
                renderInfoBox(
                  `${GLYPHS.warn} ${driftAlert?.title ?? 'LIVE DRIFT WARNING'}`,
                  [fg(PALETTE.warn, detail)],
                  { provider: pid },
                ),
              );
            }
          }
          process.stdout.write(`${parts.join('\n\n')}\n`);
        },
      ),
    );

  program
    .command('switch <provider> [query]')
    .description('Switch active account for a provider (use "-" for previous account)')
    .option('--strategy <strategy>', 'Auto-pick strategy: best, next-available, weekly-first, consume-first, priority-consume-first')
    .option('--target <target>', 'Antigravity target: all, cli, desktop', 'all')
    .option('--relaunch', 'Gracefully restart Antigravity Desktop on switch')
    .option('--close-desktop', 'Close Antigravity Desktop without relaunching')
    .option('--no-restart-daemon', 'Do not restart Codex daemon when reload-auth is unsupported')
    .option('--force', 'Activate target without saving outgoing live credential first')
    .option('--pin-global', 'Keep this Global account until explicitly unpinned')
    .option('--automatic', 'Recheck the owner policy for an external automatic selection')
    .option('--json', 'Output machine-readable JSON')
    .action(
      wrapAction(
        'switch',
        async (
          providerRaw: string,
          query: string | undefined,
          opts: {
            strategy?: SwitchStrategy;
            pinGlobal?: boolean;
            automatic?: boolean;
            target?: 'all' | 'cli' | 'desktop';
            relaunch?: boolean;
            closeDesktop?: boolean;
            restartDaemon?: boolean;
            force?: boolean;
            json?: boolean;
          },
        ) => {
          const provider = requireProvider(providerRaw);
          const res = await withRainbowSpinner(
            `Switching ${provider} account...`,
            () =>
              manager.switchAccount(provider, query, {
                pinGlobal: opts.pinGlobal,
                automatic: opts.automatic,
                strategy: opts.strategy,
                target: opts.target,
                relaunch: opts.relaunch,
                closeDesktop: opts.closeDesktop,
                restartDaemon: opts.restartDaemon,
                force: opts.force,
              }),
            { enabled: !opts.json },
          );
          if (opts.json) emitJsonSuccess('switch', res);
          else process.stdout.write(`${renderSwitchResult(res)}\n`);
        },
      ),
    );

  program.command('unpin <provider> <accountId>')
    .description('Release the manual Global pin if it still belongs to this account')
    .option('--json', 'Output machine-readable JSON')
    .action(wrapAction('unpin', async (raw: string, accountId: string, opts: { json?: boolean }) => {
      await manager.unpinGlobal(requireProvider(raw), accountId);
      if (opts.json) emitJsonSuccess('unpin', { released: true });
      else process.stdout.write('Global pin released\n');
    }));

  async function renderCapturedAccountBox(provider: ProviderId, acc: Awaited<ReturnType<typeof manager.captureCurrentAccount>>): Promise<string> {
    const theme = PROVIDER_THEME[provider];
    const infoLines = [
      `${pill('ADDED', PALETTE.ok, [8, 22, 16])} ${gradientText(provider.toUpperCase(), theme.accent, theme.secondary, true)} ${fg(PALETTE.muted, GLYPHS.arrow)} ${fg(PALETTE.text, acc.email, { bold: true })}`,
      `${fg(PALETTE.muted, 'ID:')} ${fg(PALETTE.cyan, acc.id)}  ${fg(PALETTE.dim, GLYPHS.sep)}  ${fg(PALETTE.muted, 'Plan:')} ${fg(PALETTE.gold, acc.plan ?? '-')}`,
    ];
    if (provider === 'codex' && acc.externalIds.chatgptUserId) {
      const reg = await manager.registry.load();
      const siblings = reg.accounts.filter(
        (a) =>
          a.provider === 'codex' &&
          a.id !== acc.id &&
          a.externalIds.chatgptUserId === acc.externalIds.chatgptUserId,
      );
      if (siblings.length > 0) {
        const wsList = siblings
          .map((s) => {
            const planText = [s.plan ?? '-', s.seatTier].filter(Boolean).join(' ');
            return `${s.displayName || s.id} (${planText})`;
          })
          .join(', ');
        infoLines.push(`${fg(PALETTE.muted, 'Workspaces:')} ${fg(PALETTE.text, wsList)}`);
      }
    }
    return renderInfoBox('ACCOUNT CAPTURED', infoLines, { provider });
  }

  program
    .command('add <provider>')
    .description('Capture currently signed-in account for a provider')
    .option('--alias <alias>', 'Short alias for this account')
    .option('--email <email>', 'Override detected email label')
    .option('--gcp', 'Mark Antigravity account as Google Cloud PayGo')
    .option('--project <id>', 'GCP project ID')
    .option('--region <region>', 'GCP region (global|us|eu)', 'global')
    .option('--target <target>', 'Antigravity capture target: all, cli, desktop', 'all')
    .option('--json', 'Output machine-readable JSON')
    .action(
      wrapAction(
        'add',
        async (
          providerRaw: string,
          opts: {
            alias?: string;
            email?: string;
            gcp?: boolean;
            project?: string;
            region?: string;
            target?: 'all' | 'cli' | 'desktop';
            json?: boolean;
          },
        ) => {
          const provider = requireProvider(providerRaw);
          const acc = await withRainbowSpinner(
            `Capturing active ${provider} account...`,
            () =>
              manager.captureCurrentAccount(provider, {
                alias: opts.alias,
                emailOverride: opts.email,
                gcpProject: opts.gcp ? opts.project : opts.project,
                gcpRegion: opts.gcp ? opts.region : undefined,
                target: opts.target,
              }),
            { enabled: !opts.json },
          );
          if (opts.json) emitJsonSuccess('add', { account: acc });
          else process.stdout.write(`${await renderCapturedAccountBox(provider, acc)}\n`);
        },
      ),
    );

  program
    .command('login <provider>')
    .description('Sign in to a new account and store it in accsw')
    .option('--alias <alias>', 'Short alias for this account')
    .option('--device-auth', 'Use device auth flow for Codex')
    .option('--workspace-account <id>', 'Reconnect this Codex workspace without changing the global login')
    .option('--gcp', 'Sign in with Google Cloud PayGo scopes (Antigravity)')
    .option('--project <id>', 'GCP project ID')
    .option('--region <region>', 'GCP region (global|us|eu)', 'global')
    .option('--via-agy', 'Run isolated `agy auth login` instead of direct PKCE')
    .option('--no-browser', 'Print OAuth URL without opening browser')
    .option('--json', 'Output machine-readable JSON')
    .action(
      wrapAction(
        'login',
        async (
          providerRaw: string,
          opts: {
            alias?: string;
            deviceAuth?: boolean;
            workspaceAccount?: string;
            gcp?: boolean;
            project?: string;
            region?: string;
            viaAgy?: boolean;
            browser?: boolean;
            json?: boolean;
          },
        ) => {
          const provider = requireProvider(providerRaw);
          if (opts.workspaceAccount !== undefined && provider !== 'codex') {
            throw new AccswError('usage', '--workspace-account requires Codex');
          }
          if (provider === 'claude') {
            await new Promise<void>((resolve, reject) => {
              const child = spawn('claude', ['auth', 'login'], { stdio: 'inherit' });
              child.on('error', reject);
              child.on('close', (code) =>
                code === 0 ? resolve() : reject(new AccswError('oauth_error', `claude exited ${code}`)),
              );
            });
            const acc = await manager.captureCurrentAccount('claude', { alias: opts.alias });
            if (opts.json) emitJsonSuccess('login', { account: acc });
            else process.stdout.write(`Logged in & captured Claude account: ${acc.email}\n`);
            return;
          }

          if (provider === 'codex') {
            let workspaceId: string | undefined;
            if (opts.workspaceAccount !== undefined) {
              const target = (await manager.registry.load()).accounts.find(
                (a) => a.provider === 'codex' && a.authMethod === 'chatgpt' && a.id === opts.workspaceAccount,
              );
              workspaceId = target?.externalIds.chatgptAccountId;
              if (!workspaceId || !/^[a-zA-Z0-9_-]+$/.test(workspaceId)) {
                throw new AccswError('usage', 'Unknown Codex workspace account.');
              }
            }
            // Isolate `codex login` in an empty temporary CODEX_HOME so codex.exe does not revoke the active ~/.codex/auth.json token.
            const tempCodexHome = await fsp.mkdtemp(path.join(os.tmpdir(), 'accsw-codex-login-'));
            try {
              const args = [
                'login',
                '-c',
                'cli_auth_credentials_store="file"',
                ...(workspaceId ? ['-c', `forced_chatgpt_workspace_id="${workspaceId}"`] : []),
                ...(opts.deviceAuth ? ['--device-auth'] : []),
              ];
              await new Promise<void>((resolve, reject) => {
                const child = spawn('codex', args, {
                  stdio: 'inherit',
                  env: { ...process.env, CODEX_HOME: tempCodexHome },
                });
                child.on('error', reject);
                child.on('close', (code) =>
                  code === 0 ? resolve() : reject(new AccswError('oauth_error', `codex exited ${code}`)),
                );
              });

              const tempAuthPath = path.join(tempCodexHome, 'auth.json');
              const raw = await fsp.readFile(tempAuthPath, 'utf8').catch(() => null);
              if (!raw) {
                throw new AccswError(
                  'credential_not_found',
                  'Codex login completed, but no auth.json was written to temporary CODEX_HOME.',
                );
              }
              const acc = await manager.importCodexAuthRaw(raw, {
                alias: opts.alias,
                workspaceAccount: opts.workspaceAccount,
                activateLive: !workspaceId,
              });
              if (opts.json) emitJsonSuccess('login', { account: acc });
              else process.stdout.write(`${await renderCapturedAccountBox('codex', acc)}\n`);
            } finally {
              await fsp.rm(tempCodexHome, { recursive: true, force: true }).catch(() => {});
            }
            return;
          }

          // Antigravity
          if (opts.viaAgy) {
            const built = await manager.antigravity.loginViaAgyBinary({
              slot: 1,
              alias: opts.alias,
              gcpProject: opts.gcp ? opts.project : undefined,
              gcpRegion: opts.gcp ? opts.region : undefined,
            });
            const res = await manager.commitAntigravityAccount(built);
            if (opts.json) emitJsonSuccess('login', { account: res });
            else process.stdout.write(`Logged in via agy: ${res.email}\n`);
            return;
          }

          const authMethod = opts.gcp ? 'gcp' : 'consumer';
          const session = await manager.antigravity.createLoginSession({ authMethod });
          process.stderr.write(`Open this URL to authorize:\n${session.url}\n\n`);
          if (opts.browser !== false) {
            openBrowserUrl(session.url);
          }
          const codeInput = await promptLine('Paste authorization code or callback URL: ');
          const built = await session.completeWithCode(codeInput, {
            slot: 1,
            alias: opts.alias,
            projectId: opts.gcp ? opts.project : undefined,
            region: opts.gcp ? opts.region : undefined,
          });
          const saved = await manager.commitAntigravityAccount(built);
          if (opts.json) emitJsonSuccess('login', { account: saved });
          else process.stdout.write(`Logged in Antigravity account: ${saved.email}\n`);
        },
      ),
    );

  program
    .command('add-token <provider> [token]')
    .description('Register a raw Claude setup-token or API key (pass "-" to read from stdin)')
    .option('--email <email>', 'Optional label email')
    .option('--alias <alias>', 'Short alias')
    .option('--json', 'Output machine-readable JSON')
    .action(
      wrapAction(
        'add-token',
        async (
          providerRaw: string,
          tokenArg: string | undefined,
          opts: { email?: string; alias?: string; json?: boolean },
        ) => {
          const provider = requireProvider(providerRaw);
          if (provider !== 'claude') {
            throw new AccswError('usage', 'add-token currently supports provider `claude`');
          }
          const rawToken =
            !tokenArg || tokenArg === '-' ? (await readStdinText()).trim() : tokenArg.trim();
          const acc = await manager.addClaudeToken(rawToken, {
            email: opts.email,
            alias: opts.alias,
          });
          if (opts.json) emitJsonSuccess('add-token', { account: acc });
          else process.stdout.write(`Registered Claude token account: ${acc.email} (${acc.id})\n`);
        },
      ),
    );

  program
    .command('rotate [provider]')
    .description('Auto-pick and switch to the healthiest account with remaining quota')
    .option('--strategy <strategy>', 'Strategy: best, weekly-first, consume-first, priority-consume-first', 'best')
    .option('--force', 'Rotate even if active account still has headroom')
    .option('--target <target>', 'Antigravity target: all, cli, desktop', 'all')
    .option('--relaunch', 'Relaunch Antigravity Desktop if running')
    .option('--json', 'Output machine-readable JSON')
    .action(
      wrapAction(
        'rotate',
        async (
          providerArg: string | undefined,
          opts: {
            strategy?: SwitchStrategy;
            force?: boolean;
            target?: 'all' | 'cli' | 'desktop';
            relaunch?: boolean;
            json?: boolean;
          },
        ) => {
          const list =
            providerArg && providerArg !== 'all' ? [requireProvider(providerArg)] : [...ALL_PROVIDERS];
          const results = await withRainbowSpinner(
            `Rotating ${providerArg ?? 'all providers'}...`,
            async () => {
              const out = [];
              for (const pid of list) {
                const reg = await manager.registry.load();
                if (list.length > 1 && !(await manager.shouldEvaluateAutoSelection(reg, pid))) continue;
                out.push(
                  await manager.rotateProvider(pid, {
                    strategy: opts.strategy,
                    force: opts.force,
                    target: opts.target,
                    relaunch: opts.relaunch,
                  }),
                );
              }
              return out;
            },
            { enabled: !opts.json },
          );
          if (opts.json) emitJsonSuccess('rotate', { results });
          else {
            if (results.length === 0) {
              process.stdout.write(`${renderInfoBox('ROTATE', [fg(PALETTE.muted, 'No provider has 2+ accounts to rotate.')])}\n`);
            } else {
              process.stdout.write(`${results.map((r) => renderSwitchResult(r)).join('\n\n')}\n`);
            }
          }
        },
      ),
    );

  program
    .command('auto [provider]')
    .description('Run auto-switch engine (single tick with --once, or continuous polling)')
    .option('--once', 'Execute one poll-and-switch tick and exit')
    .option('--dry-run', 'Evaluate without performing actual switches')
    .option('--interval <seconds>', 'Poll interval in seconds', '60')
    .option('--json', 'Emit NDJSON event stream')
    .action(
      wrapAction(
        'auto',
        async (
          providerArg: string | undefined,
          opts: { once?: boolean; dryRun?: boolean; interval?: string; json?: boolean },
        ) => {
          const provider =
            providerArg && providerArg !== 'all' ? requireProvider(providerArg) : undefined;
          const runOnce = async () => {
            const evs = await withRainbowSpinner(
              `Evaluating auto-switch${provider ? ` (${provider})` : ''}...`,
              () => manager.runAutoSwitchTick({ provider, dryRun: opts.dryRun }),
              { enabled: !opts.json },
            );
            for (const ev of evs) {
              if (opts.json) {
                process.stdout.write(`${JSON.stringify(ev)}\n`);
              } else {
                process.stdout.write(`${renderAutoEvent(ev)}\n`);
              }
            }
            return evs;
          };

          if (opts.once) {
            const first = await runOnce();
            if (first.some((e) => e.event === 'all-exhausted')) process.exitCode = 3;
            else if (first.some((e) => e.event === 'switch')) process.exitCode = 0;
            else process.exitCode = 2;
            return;
          }

          const intervalMs = Math.max(15, Number(opts.interval) || 60) * 1000;
          await new Promise<void>((resolve) => {
            const scheduler = new SharedAutoSwitchScheduler({
              home: manager.home,
              runTick: () => manager.runAutoSwitchTick({ provider, dryRun: opts.dryRun }),
              getIntervalMs: async () => intervalMs,
              onEvents: (evs) => {
                for (const ev of evs) {
                  if (opts.json) {
                    process.stdout.write(`${JSON.stringify(ev)}\n`);
                  } else {
                    process.stdout.write(`${renderAutoEvent(ev)}\n`);
                  }
                }
              },
            });
            scheduler.start(true);
            const stop = () => {
              void scheduler.stop().finally(() => resolve());
            };
            process.on('SIGINT', stop);
            process.on('SIGTERM', stop);
          });
        },
      ),
    );

  program
    .command('run <provider> [account] [args...]')
    .description('Launch provider CLI in an isolated per-account session directory')
    .option('--no-share-history', 'Do not link default Claude conversation history')
    .option('--isolate, --strict-isolation', 'Force isolated session directory even when Claude account is active')
    .option('--prefer-session', 'Adopt diverged isolated Codex session credentials into vault')
    .option('--prefer-vault', 'Sync vault credentials over diverged idle Codex session credentials')
    .allowUnknownOption()
    .action(
      wrapAction(
        'run',
        async (
          providerRaw: string,
          accountArg: string | undefined,
          args: string[],
          opts: {
            shareHistory?: boolean;
            isolate?: boolean;
            strictIsolation?: boolean;
            preferSession?: boolean;
            preferVault?: boolean;
          },
        ) => {
          const provider = requireProvider(providerRaw);
          if (opts.preferSession && opts.preferVault) {
            throw new AccswError('usage', 'Pass at most one of --prefer-session or --prefer-vault');
          }
          const resolveConflict = opts.preferSession
            ? 'session'
            : opts.preferVault
              ? 'vault'
              : undefined;
          process.exitCode = await manager.launchSession(provider, accountArg, args, {
            shareHistory: opts.shareHistory,
            strictIsolation: Boolean(opts.isolate || opts.strictIsolation),
            resolveConflict,
          });
        },
      ),
    );

  program
    .command('map [provider] [account] [dir]')
    .description('Bind a directory to a provider account for `accsw run`, or list mappings')
    .action(
      wrapAction(
        'map',
        async (providerRaw?: string, accountQuery?: string, dirArg?: string) => {
          if (!providerRaw) {
            const reg = await manager.registry.load();
            if (reg.dirMappings.length === 0) {
              process.stdout.write(`${renderInfoBox('DIRECTORY MAPPINGS', [fg(PALETTE.muted, 'No directory mappings configured.')])}\n`);
              return;
            }
            const table = renderTable(
              ['PROVIDER', 'ACCOUNT ID', 'DIRECTORY'],
              reg.dirMappings.map((m) => [
                fg(PROVIDER_THEME[m.provider].accent, m.provider, { bold: true }),
                fg(PALETTE.cyan, m.accountId),
                fg(PALETTE.text, m.dir),
              ]),
            ).split('\n');
            process.stdout.write(`${renderInfoBox('DIRECTORY MAPPINGS', table, { subtitle: `${reg.dirMappings.length} mapped` })}\n`);
            return;
          }
          if (!accountQuery) {
            throw new AccswError('usage', 'Usage: accsw map <provider> <account> [dir]');
          }
          const provider = requireProvider(providerRaw);
          await manager.registry.mutate((reg) => {
            const acc = manager.registry.resolveAccount(reg, provider, accountQuery);
            manager.registry.upsertDirMapping(reg, {
              provider,
              accountId: acc.id,
              dir: dirArg ?? process.cwd(),
            });
          });
          process.stdout.write(`Mapped ${path.resolve(dirArg ?? process.cwd())} -> ${provider}/${accountQuery}\n`);
        },
      ),
    );

  program
    .command('unmap [dir]')
    .description('Remove directory mappings for a directory (default: cwd)')
    .action(
      wrapAction('unmap', async (dirArg?: string) => {
        const targetDir = path.resolve(dirArg ?? process.cwd());
        const norm = process.platform === 'win32' ? targetDir.toLowerCase() : targetDir;
        await manager.registry.mutate((reg) => {
          reg.dirMappings = reg.dirMappings.filter((m) => {
            const mn = process.platform === 'win32' ? path.resolve(m.dir).toLowerCase() : path.resolve(m.dir);
            return mn !== norm;
          });
        });
        process.stdout.write(`Unmapped ${targetDir}\n`);
      }),
    );

  const presetCmd = program.command('preset').description('Manage multi-CLI workspace presets');
  presetCmd.command('list').action(
    wrapAction('preset list', async () => {
      const reg = await manager.registry.load();
      if (reg.presets.length === 0) {
        process.stdout.write(`${renderInfoBox('WORKSPACE PRESETS', [fg(PALETTE.muted, 'No presets configured. Run `accsw preset set <name> --claude ...`.')])}\n`);
        return;
      }
      const table = renderTable(
        ['PRESET', 'CLAUDE', 'CODEX', 'ANTIGRAVITY'],
        reg.presets.map((p) => [
          fg(PALETTE.gold, p.name, { bold: true }),
          fg(PROVIDER_THEME.claude.accent, p.targets.claude ?? '—'),
          fg(PROVIDER_THEME.codex.accent, p.targets.codex ?? '—'),
          fg(PROVIDER_THEME.antigravity.accent, p.targets.antigravity ?? '—'),
        ]),
      ).split('\n');
      process.stdout.write(`${renderInfoBox('WORKSPACE PRESETS', table, { subtitle: `${reg.presets.length} presets` })}\n`);
    }),
  );
  presetCmd
    .command('set <name>')
    .option('--claude <query>', 'Claude account selector')
    .option('--codex <query>', 'Codex account selector')
    .option('--agy <query>', 'Antigravity account selector')
    .option('--description <text>', 'Description')
    .action(
      wrapAction(
        'preset set',
        async (
          name: string,
          opts: { claude?: string; codex?: string; agy?: string; description?: string },
        ) => {
          await manager.registry.mutate((reg) => {
            const targets: Partial<Record<ProviderId, string>> = {};
            if (opts.claude) {
              targets.claude = manager.registry.resolveAccount(reg, 'claude', opts.claude).id;
            }
            if (opts.codex) {
              targets.codex = manager.registry.resolveAccount(reg, 'codex', opts.codex).id;
            }
            if (opts.agy) {
              targets.antigravity = manager.registry.resolveAccount(reg, 'antigravity', opts.agy).id;
            }
            manager.registry.upsertPreset(reg, {
              name,
              description: opts.description,
              targets,
            });
          });
          process.stdout.write(`Saved preset "${name}".\n`);
        },
      ),
    );
  presetCmd
    .command('use <name>')
    .option('--relaunch', 'Relaunch Antigravity Desktop if running')
    .option('--json', 'Output JSON')
    .action(
      wrapAction('preset use', async (name: string, opts: { relaunch?: boolean; json?: boolean }) => {
        const results = await manager.applyPreset(name, { relaunch: opts.relaunch });
        if (opts.json) emitJsonSuccess('preset use', { name, results });
        else {
          for (const r of results) process.stdout.write(`${renderSwitchResult(r)}\n`);
        }
      }),
    );
  presetCmd.command('remove <name>').action(
    wrapAction('preset remove', async (name: string) => {
      const removed = await manager.registry.mutate((reg) => manager.registry.removePreset(reg, name));
      process.stdout.write(removed ? `Removed preset "${name}".\n` : `Preset "${name}" not found.\n`);
    }),
  );

  const aliasCmd = program.command('alias').description('Manage account aliases');
  aliasCmd.command('set <provider> <query> <alias>').action(
    wrapAction('alias set', async (providerRaw: string, query: string, alias: string) => {
      const provider = requireProvider(providerRaw);
      const updated = await manager.registry.mutate((reg) =>
        manager.registry.setAlias(reg, provider, query, alias),
      );
      process.stdout.write(`Alias set: ${provider} ${updated.email} -> ${updated.alias}\n`);
    }),
  );
  aliasCmd.command('clear <provider> <query>').action(
    wrapAction('alias clear', async (providerRaw: string, query: string) => {
      const provider = requireProvider(providerRaw);
      const updated = await manager.registry.mutate((reg) =>
        manager.registry.setAlias(reg, provider, query, undefined),
      );
      process.stdout.write(`Alias cleared for ${updated.email}\n`);
    }),
  );
  aliasCmd.command('list').action(
    wrapAction('alias list', async () => {
      const reg = await manager.registry.load();
      const aliased = reg.accounts.filter((a) => Boolean(displayAlias(a)));
      if (aliased.length === 0) {
        process.stdout.write(`${renderInfoBox('ACCOUNT ALIASES', [fg(PALETTE.muted, 'No aliases configured.')])}\n`);
        return;
      }
      const table = renderTable(
        ['PROVIDER', 'ALIAS', 'EMAIL', 'ID'],
        aliased.map((acc) => [
          fg(PROVIDER_THEME[acc.provider].accent, acc.provider, { bold: true }),
          fg(PALETTE.gold, displayAlias(acc)!, { bold: true }),
          fg(PALETTE.text, acc.email),
          fg(PALETTE.dim, acc.id),
        ]),
      ).split('\n');
      process.stdout.write(`${renderInfoBox('ACCOUNT ALIASES', table, { subtitle: `${aliased.length} aliases` })}\n`);
    }),
  );

  program.command('disable <provider> <query>').action(
    wrapAction('disable', async (providerRaw: string, query: string) => {
      const provider = requireProvider(providerRaw);
      const acc = await manager.registry.mutate((reg) => {
        const found = manager.registry.resolveAccount(reg, provider, query);
        found.disabled = true;
        return found;
      });
      process.stdout.write(`Disabled ${provider} account ${acc.email} from auto-rotation.\n`);
    }),
  );

  program.command('enable <provider> <query>').action(
    wrapAction('enable', async (providerRaw: string, query: string) => {
      const provider = requireProvider(providerRaw);
      const acc = await manager.registry.mutate((reg) => {
        const found = manager.registry.resolveAccount(reg, provider, query);
        found.disabled = false;
        return found;
      });
      process.stdout.write(`Enabled ${provider} account ${acc.email} for auto-rotation.\n`);
    }),
  );

  program
    .command('threshold <provider> <query> [pct]')
    .option('--unset', 'Clear per-account threshold override')
    .action(
      wrapAction(
        'threshold',
        async (providerRaw: string, query: string, pctArg: string | undefined, opts: { unset?: boolean }) => {
          const provider = requireProvider(providerRaw);
          await manager.registry.mutate((reg) => {
            const acc = manager.registry.resolveAccount(reg, provider, query);
            if (opts.unset) {
              delete acc.thresholdPct;
            } else {
              const pct = Number(pctArg);
              if (!Number.isFinite(pct) || pct < 50 || pct > 99.9) {
                throw new AccswError('usage', 'Threshold must be between 50 and 99.9');
              }
              acc.thresholdPct = pct;
            }
          });
          process.stdout.write(`Updated threshold for ${provider}/${query}.\n`);
        },
      ),
    );

  program
    .command('priority <provider> <query> [tier]')
    .option('--unset', 'Reset priority tier to 0')
    .action(
      wrapAction(
        'priority',
        async (providerRaw: string, query: string, tierArg: string | undefined, opts: { unset?: boolean }) => {
          const provider = requireProvider(providerRaw);
          await manager.registry.mutate((reg) => {
            const acc = manager.registry.resolveAccount(reg, provider, query);
            if (opts.unset) {
              delete acc.priorityTier;
            } else {
              const tier = Number(tierArg);
              if (!Number.isInteger(tier) || tier < 0 || tier > 1000) {
                throw new AccswError('usage', 'Priority tier must be an integer 0..1000');
              }
              acc.priorityTier = tier;
            }
          });
          process.stdout.write(`Updated priority tier for ${provider}/${query}.\n`);
        },
      ),
    );

  program
    .command('remove <provider> [queries...]')
    .alias('rm')
    .option('--all', 'Remove all accounts for this provider')
    .option('--yes', 'Skip interactive confirmation')
    .option('--json', 'Output JSON')
    .action(
      wrapAction(
        'remove',
        async (
          providerRaw: string,
          queries: string[],
          opts: { all?: boolean; yes?: boolean; json?: boolean },
        ) => {
          const provider = requireProvider(providerRaw);
          if (!opts.all && queries.length === 0) {
            throw new AccswError('usage', 'Specify account selectors or --all');
          }
          if (!opts.yes && process.stdin.isTTY && !opts.json) {
            const ans = await promptLine(`Remove ${opts.all ? 'ALL' : queries.join(', ')} from ${provider}? [y/N]: `);
            if (ans.toLowerCase() !== 'y' && ans.toLowerCase() !== 'yes') {
              process.stdout.write('Aborted.\n');
              return;
            }
          }
          const removed = await manager.removeAccounts(provider, queries, { all: opts.all });
          if (opts.json) emitJsonSuccess('remove', { removed });
          else process.stdout.write(`Removed ${removed.length} account(s) from ${provider}.\n`);
        },
      ),
    );

  const codexCmd = program.command('codex').description('Codex-specific utilities');
  codexCmd
    .command('reset <query>')
    .description('Redeem a Codex reset credit (requires explicit 2-step confirmation)')
    .option('--credit-id <id>', 'Specific reset credit ID')
    .option('--request-id <id>', 'Idempotency key for this confirmed credit redemption')
    .option('--confirm', 'Confirm consuming one paid reset credit')
    .option('--json', 'Output JSON')
    .action(
      wrapAction(
        'codex reset',
        async (query: string, opts: { creditId?: string; requestId?: string; confirm?: boolean; json?: boolean }) => {
          let confirmed = Boolean(opts.confirm);
          if (!confirmed && process.stdin.isTTY && !opts.json) {
            const ans = await promptLine(
              `WARNING: This consumes 1 paid Codex reset credit for "${query}". Type REDEEM to confirm: `,
            );
            confirmed = ans === 'REDEEM';
          }
          const res = await manager.redeemCodexResetCredit({
            query,
            creditId: opts.creditId,
            redeemRequestId: opts.requestId,
            confirmed,
          });
          if (opts.json) emitJsonSuccess('codex reset', res);
          else process.stdout.write(`Reset credit outcome: ${res.outcome} (credit ${res.creditId})\n`);
        },
      ),
    );

  codexCmd
    .command('app')
    .description('Launch Codex Desktop App with CODEX_CLI_PATH bound to codex')
    .option('--id <query>', 'Switch to this Codex account before launching')
    .option('--codex-cli-path <path>', 'Explicit path to Codex CLI binary')
    .option('--app-path <path>', 'Explicit path to Codex Desktop App binary')
    .option('--dry-run', 'Resolve binary paths without launching the Desktop App')
    .option('--json', 'Output JSON')
    .action(
      wrapAction(
        'codex app',
        async (opts: {
          id?: string;
          codexCliPath?: string;
          appPath?: string;
          dryRun?: boolean;
          json?: boolean;
        }) => {
          if (opts.id) {
            await manager.switchAccount('codex', opts.id);
          }
          const res = await launchCodexApp({
            codexHome: getCodexHome(),
            codexCliPath: opts.codexCliPath,
            appPath: opts.appPath,
            dryRun: opts.dryRun,
          });
          if (opts.json) emitJsonSuccess('codex app', res);
          else {
            process.stdout.write(
              `${res.launched ? 'Launched' : '[DRY-RUN] Resolved'} Codex App (${res.appPath}) with CODEX_CLI_PATH=${res.codexCliPath}\n`,
            );
          }
        },
      ),
    );

  const agyCmd = program.command('agy').description('Antigravity-specific utilities');
  agyCmd
    .command('usage [query]')
    .option('--all', 'Compare grouped quotas across all Antigravity accounts')
    .option('--json', 'Output JSON')
    .action(
      wrapAction('agy usage', async (query: string | undefined, opts: { all?: boolean; json?: boolean }) => {
        const reg = await manager.registry.load();
        const accounts = opts.all
          ? manager.registry.listAccounts(reg, 'antigravity')
          : query
            ? [manager.registry.resolveAccount(reg, 'antigravity', query)]
            : [];

        if (accounts.length === 0) {
          const snap = await withRainbowSpinner(
            'Fetching live Antigravity quota...',
            async () => {
              const live = await readLiveAgyCredential(manager.osSecurity);
              return fetchAgyUsage('live', live.parsed, manager.http);
            },
            { enabled: !opts.json },
          );
          if (opts.json) emitJsonSuccess('agy usage', { accounts: [snap] });
          else {
            process.stdout.write(
              `${renderAgyUsageReport([{ accountId: 'live', email: 'live-session', active: true, usage: snap }])}\n`,
            );
          }
          return;
        }

        const activeId = reg.providers.antigravity.activeAccountId;
        const results = await withRainbowSpinner(
          `Fetching Antigravity quotas for ${accounts.length} account(s)...`,
          async () => {
            const out: Array<{
              accountId: string;
              email: string;
              alias?: string;
              active: boolean;
              usage?: Awaited<ReturnType<typeof fetchAgyUsage>>;
              error?: string;
            }> = [];
            for (const acc of accounts) {
              const raw = await manager.vault.loadSecret('antigravity', acc.id);
              if (!raw) {
                if (!opts.all) {
                  throw new AccswError('credential_not_found', `Missing stored secret for ${acc.email}`);
                }
                out.push({
                  accountId: acc.id,
                  email: acc.email,
                  alias: displayAlias(acc),
                  active: acc.id === activeId,
                  error: 'missing_secret',
                });
                continue;
              }
              try {
                const parsed = parseAgyCredential(raw);
                const snap = await fetchAgyUsage(acc.id, parsed, manager.http);
                out.push({
                  accountId: acc.id,
                  email: acc.email,
                  alias: displayAlias(acc),
                  active: acc.id === activeId,
                  usage: snap,
                });
              } catch (err) {
                if (!opts.all) throw err;
                out.push({
                  accountId: acc.id,
                  email: acc.email,
                  alias: displayAlias(acc),
                  active: acc.id === activeId,
                  error: err instanceof Error ? err.message : String(err),
                });
              }
            }
            return out;
          },
          { enabled: !opts.json },
        );
        const failedCount = results.filter((r) => r.error).length;
        if (opts.json) {
          emitJsonSuccess('agy usage', {
            accounts: results.map((r) => ({
              accountId: r.accountId,
              email: r.email,
              alias: r.alias,
              active: r.active,
              ...(r.usage ?? {}),
              ...(r.error ? { error: r.error } : {}),
            })),
            failedCount,
          });
        } else {
          if (failedCount > 0) {
            process.stderr.write(
              `${fg(PALETTE.warn, `${GLYPHS.warn} warning:`)} quota lookup failed for ${failedCount} account(s)\n`,
            );
          }
          process.stdout.write(`${renderAgyUsageReport(results)}\n`);
        }
      }),
    );

  program
    .command('export <file>')
    .description('Export stored accounts to a file (pass --encrypted --passphrase for safe transfer)')
    .option('--provider <provider>', 'Export only one provider')
    .option('--encrypted', 'Encrypt export bundle with passphrase')
    .option('--passphrase <pw>', 'Encryption passphrase')
    .option('--cpa', 'Export Codex ChatGPT accounts in CLIProxyAPI JSON format')
    .action(
      wrapAction(
        'export',
        async (
          file: string,
          opts: { provider?: string; encrypted?: boolean; passphrase?: string; cpa?: boolean },
        ) => {
          const provider = opts.provider ? requireProvider(opts.provider) : undefined;
          let passphrase = opts.passphrase;
          if (opts.encrypted && !passphrase) {
            if (!process.stdin.isTTY) {
              throw new AccswError('usage', '--passphrase is required with --encrypted in non-TTY mode');
            }
            passphrase = await promptLine('Enter export passphrase: ');
          }
          const content = await manager.exportBundle({ provider, passphrase, cpa: opts.cpa });
          if (file === '-') {
            process.stdout.write(content);
          } else {
            await fsp.writeFile(file, content, { mode: 0o600 });
            process.stdout.write(`Exported to ${path.resolve(file)}\n`);
          }
        },
      ),
    );

  program
    .command('import <file>')
    .description('Import accounts from an accsw bundle, encrypted vault file, or Codex CPA JSON')
    .option('--provider <provider>', 'Provider hint (e.g. codex)')
    .option('--passphrase <pw>', 'Passphrase for encrypted .accsw-vault.enc bundle')
    .option('--cpa', 'Import CLIProxyAPI JSON')
    .option('--force', 'Overwrite existing accounts')
    .action(
      wrapAction(
        'import',
        async (
          file: string,
          opts: { provider?: string; passphrase?: string; cpa?: boolean; force?: boolean },
        ) => {
          const rawContent = file === '-' ? await readStdinText() : await fsp.readFile(file, 'utf8');
          const providerHint = opts.provider ? requireProvider(opts.provider) : undefined;
          const res = await manager.importBundle({
            rawContent,
            providerHint,
            passphrase: opts.passphrase,
            cpa: opts.cpa,
            force: opts.force,
          });
          process.stdout.write(`Imported: ${res.imported}, Skipped: ${res.skipped}\n`);
        },
      ),
    );

  program
    .command('migrate')
    .description('Read-only import from existing legacy local stores')
    .option('--from <source>', 'Legacy store source or all', 'all')
    .option('--dry-run', 'Preview what would be imported without writing')
    .option('--json', 'Output machine-readable JSON')
    .action(
      wrapAction('migrate', async (opts: { from?: string; dryRun?: boolean; json?: boolean }) => {
        const src = (opts.from ?? 'all') as MigrateSource;
        if (!['cswap', 'codex-auth', 'agy-auth', 'all'].includes(src)) {
          throw new AccswError('usage', `Invalid --from source "${src}"`);
        }
        const report = await withRainbowSpinner(
          opts.dryRun ? `Scanning legacy stores (${src})...` : `Migrating accounts from ${src}...`,
          () => manager.migrateFromLegacy(src, Boolean(opts.dryRun)),
          { enabled: !opts.json },
        );
        if (opts.json) emitJsonSuccess('migrate', report);
        else process.stdout.write(`${renderMigrateReport(report)}\n`);
      }),
    );

  program
    .command('config [action] [key] [value]')
    .description('Inspect or update accsw settings (get, set, unset, path)')
    .option('--json', 'Output JSON')
    .action(
      wrapAction(
        'config',
        async (action?: string, key?: string, value?: string, opts?: { json?: boolean }) => {
          if (action === 'path') {
            process.stdout.write(`${manager.registry.filePath}\n`);
            return;
          }
          if (!action || action === 'list') {
            const reg = await manager.registry.load();
            if (opts?.json) emitJsonSuccess('config', reg.settings);
            else {
              const entries: string[][] = [];
              const flatten = (obj: Record<string, unknown>, prefix = '') => {
                for (const [k, v] of Object.entries(obj)) {
                  const fullKey = prefix ? `${prefix}.${k}` : k;
                  if (v && typeof v === 'object' && !Array.isArray(v)) {
                    flatten(v as Record<string, unknown>, fullKey);
                  } else {
                    entries.push([
                      fg(PALETTE.cyan, fullKey, { bold: true }),
                      fg(typeof v === 'boolean' ? (v ? PALETTE.ok : PALETTE.warn) : PALETTE.text, JSON.stringify(v)),
                    ]);
                  }
                }
              };
              flatten(reg.settings as unknown as Record<string, unknown>);
              const table = renderTable(['SETTING', 'VALUE'], entries).split('\n');
              process.stdout.write(`${renderInfoBox('ACCSW CONFIGURATION', table, { subtitle: manager.registry.filePath })}\n`);
            }
            return;
          }
          if (action === 'get' && key) {
            const reg = await manager.registry.load();
            const parts = key.split('.');
            let cur: unknown = reg.settings;
            for (const p of parts) {
              cur = cur && typeof cur === 'object' ? (cur as Record<string, unknown>)[p] : undefined;
            }
            process.stdout.write(`${JSON.stringify(cur)}\n`);
            return;
          }
          if (action === 'set' && key && value !== undefined) {
            const updated = await manager.registry.mutate((reg) =>
              manager.registry.updateSettings(reg, key, value),
            );
            process.stdout.write(`Updated ${key}.\n`);
            if (opts?.json) emitJsonSuccess('config', updated);
            return;
          }
          if (action === 'unset' && key) {
            await manager.registry.mutate((reg) => manager.registry.updateSettings(reg, key, undefined));
            process.stdout.write(`Reset ${key} to default.\n`);
            return;
          }
          throw new AccswError('usage', 'Usage: accsw config [list|get <k>|set <k> <v>|unset <k>|path]');
        },
      ),
    );

  program
    .command('clean')
    .description('Prune orphan vault files beyond active registry accounts')
    .option('--dry-run', 'Show files that would be removed')
    .option('--json', 'Output JSON')
    .action(
      wrapAction('clean', async (opts: { dryRun?: boolean; json?: boolean }) => {
        const reg = await manager.registry.load();
        const removed: string[] = [];
        for (const pid of ALL_PROVIDERS) {
          const dir = path.join(manager.home, 'vault', pid);
          const entries = await fsp.readdir(dir).catch(() => []);
          const valid = new Set(
            reg.accounts
              .filter((a) => a.provider === pid)
              .flatMap((a) => expectedVaultFilenames(a.provider, a.id)),
          );
          for (const file of entries) {
            if (!valid.has(file)) {
              const full = path.join(dir, file);
              if (!opts.dryRun) await fsp.unlink(full).catch(() => {});
              removed.push(full);
            }
          }
        }
        if (opts.json) emitJsonSuccess('clean', { dryRun: Boolean(opts.dryRun), removed });
        else {
          const modeTag = opts.dryRun ? pill('DRY-RUN', PALETTE.warn, [24, 16, 4]) : pill('CLEANED', PALETTE.ok, [8, 22, 16]);
          const lines = [
            `${modeTag} ${fg(PALETTE.text, `${removed.length} orphan vault file(s).`, { bold: true })}`,
            ...removed.map((f) => `  ${fg(PALETTE.muted, `${GLYPHS.branch} ${f}`)}`),
          ];
          process.stdout.write(`${renderInfoBox('VAULT CLEANUP', lines)}\n`);
        }
      }),
    );

  program
    .command('doctor')
    .description('Diagnose installed CLIs, keyring/file health, daemon, proxy, and drift')
    .option('--json', 'Output machine-readable JSON')
    .action(
      wrapAction('doctor', async (opts: { json?: boolean }) => {
        const report = await withRainbowSpinner(
          'Running system diagnostics...',
          () => manager.doctor(),
          { enabled: !opts.json },
        );
        if (opts.json) emitJsonSuccess('doctor', report);
        else process.stdout.write(`${renderDoctorReport(report)}\n`);
      }),
    );

  program
    .command('repair')
    .description('Preview or apply safe v1->v2 vault/snapshot migration and transaction reconciliation')
    .option('--apply', 'Apply planned repairs (defaults to read-only --dry-run)')
    .option('--dry-run', 'Preview planned repairs without modifying files (default)')
    .option('--provider <provider>', 'Limit repair to one provider')
    .option('--no-migrate-vault', 'Skip legacy vault/snapshot migration')
    .option('--no-reconcile-tx', 'Skip pending transaction reconciliation')
    .option('--json', 'Output machine-readable JSON')
    .action(
      wrapAction(
        'repair',
        async (opts: {
          apply?: boolean;
          dryRun?: boolean;
          provider?: string;
          migrateVault?: boolean;
          reconcileTx?: boolean;
          json?: boolean;
        }) => {
          const provider = opts.provider ? requireProvider(opts.provider) : undefined;
          const dryRun = opts.dryRun ? true : !opts.apply;
          const report = await manager.repair({
            dryRun,
            migrateVault: opts.migrateVault,
            reconcileTx: opts.reconcileTx,
            provider,
          });
          if (opts.json) {
            emitJsonSuccess('repair', report);
          } else {
            const tag = report.dryRun
              ? pill('DRY-RUN', PALETTE.warn, [24, 16, 4])
              : pill('REPAIR', PALETTE.ok, [8, 22, 16]);
            const lines = [
              `${tag} ${fg(PALETTE.text, `${report.actions.length} action(s): ${report.summary.planned} planned, ${report.summary.applied} applied, ${report.summary.skipped} skipped, ${report.summary.failed} failed`, { bold: true })}`,
              ...report.actions.map(
                (a) =>
                  `  ${fg(PALETTE.cyan, `[${a.status}]`)} ${fg(PALETTE.text, `${a.kind} (${a.target})`)} — ${fg(PALETTE.muted, a.detail)}`,
              ),
            ];
            process.stdout.write(`${renderInfoBox('RECOVERY & MIGRATION', lines)}\n`);
          }
          if (report.summary.failed > 0) {
            process.exitCode = 1;
          }
        },
      ),
    );

  program
    .command('completion <shell>')
    .description('Print shell completion script (pwsh, bash, zsh, fish)')
    .action(
      wrapAction('completion', async (shell: string) => {
        if (!['pwsh', 'bash', 'zsh', 'fish'].includes(shell)) {
          throw new AccswError('usage', `Unsupported shell "${shell}". Expected pwsh, bash, zsh, or fish.`);
        }
        process.stdout.write(generateCompletionScript(shell as ShellKind));
      }),
    );

  program
    .command('tui')
    .alias('watch')
    .description('Open interactive terminal dashboard')
    .action(
      wrapAction('tui', async () => {
        process.exitCode = await runLiveTui(manager);
      }),
    );

  program
    .command('ui')
    .description('Start localhost Mission Control Web UI')
    .option('--port <port>', 'Port on 127.0.0.1 (default: ephemeral or 47821)', '47821')
    .option('--no-open', 'Do not launch browser automatically')
    .option('--app', 'Open in standalone app window on Windows')
    .action(
      wrapAction('ui', async (opts: { port?: string; open?: boolean; app?: boolean }) => {
        const parsedPort = Number(opts.port ?? 47821);
        const port = Number.isFinite(parsedPort) && parsedPort >= 0 ? parsedPort : 0;
        let started;
        try {
          started = await startLocalServer({ manager, port });
        } catch {
          started = await startLocalServer({ manager, port: 0 });
        }

        process.stdout.write(
          `${renderInfoBox('MISSION CONTROL WEB UI', [
            `${pill('ONLINE', PALETTE.ok, [8, 22, 16])} ${fg(PALETTE.text, 'AI Account Switch UI listening on', { bold: true })}`,
            `  ${fg(PALETTE.cyan, started.authenticatedUrl, { bold: true })}`,
            `  ${fg(PALETTE.muted, 'Press Ctrl+C to stop.')}`,
          ])}\n`,
        );
        if (opts.open !== false) {
          openBrowserUrl(started.authenticatedUrl, Boolean(opts.app));
        }

        await new Promise<void>((resolve) => {
          const shutdown = () => {
            void started.close().then(resolve);
          };
          process.on('SIGINT', shutdown);
          process.on('SIGTERM', shutdown);
        });
      }),
    );

  return program;
}

export async function main(argv = process.argv): Promise<void> {
  const program = buildProgram();
  if (argv.length <= 2) {
    if (process.stdin.isTTY && process.stdout.isTTY) {
      process.exitCode = await runLiveTui(new AccountSwitchManager());
      return;
    }
    await program.parseAsync([argv[0] ?? 'node', argv[1] ?? 'accsw', 'status']);
    return;
  }
  await program.parseAsync(argv);
}

// Keep unused fs import check clean if needed
void fs;
