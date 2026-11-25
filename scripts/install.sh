#!/usr/bin/env sh
set -eu

REPO="${ACCSW_REPO:-RuanQingYi/ai-account-switch}"
REF="${ACCSW_REF:-main}"
METHOD="${ACCSW_METHOD:-auto}"

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: missing required command '$1'. $2" >&2
    exit 1
  fi
}

need_cmd node "Install Node.js >= 22 from https://nodejs.org"
need_cmd npm "npm must be installed alongside Node.js >= 22"

NODE_VER="$(node -p 'process.versions.node')"
NODE_MAJOR="$(printf '%s' "$NODE_VER" | cut -d. -f1)"
if [ "$NODE_MAJOR" -lt 22 ]; then
  echo "error: Node.js >= 22.0.0 is required (detected v$NODE_VER)." >&2
  exit 1
fi

installed=0
if [ "$METHOD" = "release" ] || [ "$METHOD" = "auto" ]; then
  if command -v gh >/dev/null 2>&1; then
    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "$TMP_DIR"' EXIT HUP INT TERM
    if gh release download --repo "$REPO" --pattern "accsw-*.tgz" --dir "$TMP_DIR" >/dev/null 2>&1; then
      TGZ="$(find "$TMP_DIR" -maxdepth 1 -name 'accsw-*.tgz' | head -n 1)"
      if [ -n "$TGZ" ]; then
        echo "Installing accsw from GitHub Release tarball ($TGZ)..."
        npm install -g "$TGZ"
        installed=1
      fi
    fi
  elif [ "$METHOD" = "release" ]; then
    echo "error: ACCSW_METHOD=release requires authenticated 'gh' CLI." >&2
    exit 1
  fi
fi

if [ "$installed" -eq 0 ]; then
  need_cmd git "Install Git before installing from a Git repository"
  if [ "$METHOD" = "ssh" ]; then
    GIT_URL="git+ssh://git@github.com/${REPO}.git#${REF}"
  else
    GIT_URL="git+https://github.com/${REPO}.git#${REF}"
  fi
  echo "Installing accsw from ${GIT_URL}..."
  npm_config_allow_git=all npm_config_allow_scripts=accsw,koffi npm install -g "$GIT_URL"
fi

echo "Installed AI Account Switch (accsw v$(accsw --version)). Run 'accsw doctor' to verify."
