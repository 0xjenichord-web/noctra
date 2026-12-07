#!/data/data/com.termux/files/usr/bin/bash

TARGET_PATH="$1"
LANG="$2"

if [ -z "$TARGET_PATH" ] || [ -z "$LANG" ]; then
  echo "Usage: noctra-watch.sh <target_path> <language>"
  echo "Example: noctra-watch.sh targets/startup-backend/worker python"
  exit 1
fi

echo "👁️  Manual Watch Mode for: $TARGET_PATH ($LANG)"
echo "   Checking for changes every 2 seconds..."
echo "   Press Ctrl+C to stop"
echo ""

# Simpan timestamp awal
LAST_MOD=$(stat -c %Y "$TARGET_PATH"/*.py 2>/dev/null | sort -n | tail -1)

while true; do
  sleep 2
  
  # Cek timestamp terbaru
  CURRENT_MOD=$(stat -c %Y "$TARGET_PATH"/*.py 2>/dev/null | sort -n | tail -1)
  
  if [ "$CURRENT_MOD" != "$LAST_MOD" ]; then
    echo "📝 File changed! Scanning..."
    noctra "$TARGET_PATH" "$LANG"
    echo ""
    echo "─────────────────────────────────────"
    LAST_MOD="$CURRENT_MOD"
  fi
done
