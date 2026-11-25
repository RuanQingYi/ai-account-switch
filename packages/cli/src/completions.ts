export type ShellKind = 'pwsh' | 'bash' | 'zsh' | 'fish';

const COMMANDS = [
  'status',
  'list',
  'switch',
  'add',
  'login',
  'add-token',
  'rotate',
  'auto',
  'run',
  'map',
  'unmap',
  'preset',
  'alias',
  'disable',
  'enable',
  'threshold',
  'priority',
  'remove',
  'codex',
  'agy',
  'export',
  'import',
  'migrate',
  'config',
  'clean',
  'doctor',
  'completion',
  'tui',
  'watch',
  'ui',
];

const PROVIDERS = ['claude', 'codex', 'antigravity', 'agy', 'cc', 'cx'];

export function generateCompletionScript(shell: ShellKind): string {
  const cmds = COMMANDS.join(' ');
  const provs = PROVIDERS.join(' ');

  if (shell === 'pwsh') {
    return `Register-ArgumentCompleter -Native -CommandName accsw -ScriptBlock {
  param($wordToComplete, $commandAst, $cursorPosition)
  $tokens = $commandAst.CommandElements | ForEach-Object { $_.ToString() }
  $commands = @(${COMMANDS.map((c) => `'${c}'`).join(', ')})
  $providers = @(${PROVIDERS.map((p) => `'${p}'`).join(', ')})
  if ($tokens.Count -le 2) {
    $commands | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
      [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
    return
  }
  $providers | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
  }
}
`;
  }

  if (shell === 'bash') {
    return `_accsw_completions() {
  local cur="\${COMP_WORDS[COMP_CWORD]}"
  if [[ \${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${cmds}" -- "\${cur}") )
  elif [[ \${COMP_CWORD} -eq 2 ]]; then
    COMPREPLY=( $(compgen -W "${provs}" -- "\${cur}") )
  fi
}
complete -F _accsw_completions accsw
`;
  }

  if (shell === 'zsh') {
    return `#compdef accsw
_accsw() {
  local -a commands providers
  commands=(${COMMANDS.map((c) => `'${c}'`).join(' ')})
  providers=(${PROVIDERS.map((p) => `'${p}'`).join(' ')})
  if (( CURRENT == 2 )); then
    _describe 'command' commands
  elif (( CURRENT == 3 )); then
    _describe 'provider' providers
  fi
}
compdef _accsw accsw
`;
  }

  return `# fish completion for accsw
set -l commands ${cmds}
set -l providers ${provs}
complete -c accsw -f -n "not __fish_seen_subcommand_from $commands" -a "$commands"
complete -c accsw -f -n "__fish_seen_subcommand_from switch add login list rotate auto run alias disable enable remove" -a "$providers"
`;
}
