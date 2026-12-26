#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "$0")" && pwd -P)"
REX_CONFIG_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/rex"
PLUGIN_DIR="$REX_CONFIG_DIR/plugins"
TARGET_LINK="$PLUGIN_DIR/rex-md-preview"
STATE_DIR="${REX_MD_PREVIEW_STATE_DIR:-$HOME/.local/state/rex-md-preview}"

resolve_link_target() {
  local link_path="$1"
  local link_target
  link_target="$(readlink "$link_path")"
  local resolved_target=""
  if [[ "$link_target" = /* ]]; then
    resolved_target="$(cd "$(dirname "$link_target")" 2>/dev/null && printf '%s/%s\n' "$(pwd -P)" "$(basename "$link_target")" || true)"
  else
    resolved_target="$(cd "$(dirname "$link_path")/$(dirname "$link_target")" 2>/dev/null && printf '%s/%s\n' "$(pwd -P)" "$(basename "$link_target")" || true)"
  fi
  LINK_TARGET="$link_target"
  RESOLVED_TARGET="$resolved_target"
}

if [[ "$#" -gt 1 ]] || { [[ "$#" -eq 1 ]] && [[ "$1" != "--uninstall" ]]; }; then
  echo "Usage: $0 [--uninstall]" >&2
  exit 2
fi

if [[ "${1:-}" == "--uninstall" ]]; then
  if [[ -L "$TARGET_LINK" ]]; then
    resolve_link_target "$TARGET_LINK"
    if [[ "$LINK_TARGET" == "$REPO_DIR" || "$RESOLVED_TARGET" == "$REPO_DIR" ]]; then
      rm "$TARGET_LINK"
      echo "Removed symlink $TARGET_LINK"
    else
      echo "Preserved symlink $TARGET_LINK (points to $LINK_TARGET, not $REPO_DIR)" >&2
    fi
  elif [[ -e "$TARGET_LINK" ]]; then
    echo "Preserved non-symlink path $TARGET_LINK" >&2
  fi
  if [[ -d "$STATE_DIR" ]]; then
    PYTHON_BIN="${PYTHON_BIN:-$(command -v python3 || echo /usr/bin/python3)}"
    if REX_MD_PREVIEW_STATE_DIR="$STATE_DIR" "$PYTHON_BIN" "$REPO_DIR/bin/open_preview.py" stop >/dev/null; then
      rm -f "$STATE_DIR/server.json" "$STATE_DIR/server.lock" "$STATE_DIR/instance.lock" "$STATE_DIR/server.log"
      if rmdir "$STATE_DIR" 2>/dev/null; then
        echo "Stopped server and removed state directory $STATE_DIR"
      else
        echo "Stopped server and removed plugin state files (preserved non-empty $STATE_DIR)"
      fi
    else
      echo "Error: failed to stop rex-md-preview server; preserving $STATE_DIR" >&2
      exit 1
    fi
  fi
  echo "Remember to remove the rex-md-preview line from $REX_CONFIG_DIR/init.lua and run: rex config reload"
  exit 0
fi

mkdir -p "$PLUGIN_DIR"
if [[ -L "$TARGET_LINK" ]]; then
  resolve_link_target "$TARGET_LINK"
  if [[ "$LINK_TARGET" == "$REPO_DIR" || "$RESOLVED_TARGET" == "$REPO_DIR" ]]; then
    echo "Already linked $TARGET_LINK -> $REPO_DIR"
  else
    echo "Error: $TARGET_LINK is a symlink pointing to $LINK_TARGET, not $REPO_DIR; refusing to overwrite" >&2
    exit 1
  fi
elif [[ -e "$TARGET_LINK" ]]; then
  existing_real="$(cd "$TARGET_LINK" 2>/dev/null && pwd -P || true)"
  if [[ "$existing_real" == "$REPO_DIR" ]]; then
    echo "Already installed in place at $TARGET_LINK"
  else
    echo "Error: $TARGET_LINK already exists and is not a symlink; refusing to overwrite" >&2
    exit 1
  fi
else
  ln -s "$REPO_DIR" "$TARGET_LINK"
  echo "Linked $TARGET_LINK -> $REPO_DIR"
fi

chmod +x "$REPO_DIR/bin/open_preview.py" "$REPO_DIR/bin/server.py"
echo ""
echo "Add to $REX_CONFIG_DIR/init.lua:"
echo '  require("plugins.rex-md-preview").setup({'
echo '    key = { "ctrl+m", "ctrl+[KeyM]" },'
echo '  })'
echo ""
echo "Then run: rex config check && rex config reload"
