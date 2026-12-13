#!/bin/sh
# Records the README demo: a scripted webmail walkthrough (Playwright,
# Chromium, 1920x1080) against a fresh device lab seeded with synthetic mail,
# then encodes assets/readme/demo.mp4 (1080p) and assets/readme/demo.gif.
# Needs Docker; deletes the lab afterwards.
#
#   scripts/record-demo.sh
set -eu
cd "$(dirname "$0")/.."
if [ -f .device.env ]; then
  echo ".device.env exists: stop the device lab first (scripts/device-lab.sh down)" >&2
  exit 2
fi
export RMAIL_DEVICE_HOST=mail.lab.test RMAIL_DEVICE_SANS=DNS:mail.lab.test
export RMAIL_DEVICE_OVERLAY=lab/compose.ui.yaml
export COMPOSE_PROJECT_NAME="${COMPOSE_PROJECT_NAME:-rmail-demo}"
# Git Bash on Windows: Docker needs D:/... host paths, not /d/...
ROOT=$(pwd -W 2>/dev/null || pwd)
OUT="$ROOT/target/demo"
rm -rf "$OUT" && mkdir -p "$OUT"
trap 'sh scripts/device-lab.sh down >/dev/null 2>&1' EXIT
sh scripts/device-lab.sh up | grep -q "mailbox HTTP 20" || { echo "device lab: test mailbox not created" >&2; exit 1; }
. ./.device.env
NET="${COMPOSE_PROJECT_NAME}_device"
api() { docker run --rm --network "$NET" curlimages/curl:8.14.1 -sk "$@"; }

# Synthetic senders, each a lab mailbox, so submission accepts their From.
TOKEN=$(api -X POST -H 'Content-Type: application/json' \
  -d "{\"username\":\"labadmin\",\"password\":\"$RMAIL_DEVICE_ADMIN_PASSWORD\"}" \
  https://rmail:8443/api/v1/admin/session | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
SENDER_PASSWORD="demo-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
send() { # from-user display-name subject body
  api -o /dev/null -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d "{\"address\":\"$1@lab.test\",\"name\":\"$2\",\"password\":\"$SENDER_PASSWORD\"}" \
    https://rmail:8443/api/v1/admin/mailboxes
  printf 'From: %s <%s@lab.test>\r\nTo: Phone Test <phone@lab.test>\r\nSubject: %s\r\nDate: %s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n' \
    "$2" "$1" "$3" "$(date -R)" "$4" |
    docker run --rm -i --network "$NET" curlimages/curl:8.14.1 -sk --ssl-reqd \
      --url smtps://rmail:465 --user "$1@lab.test:$SENDER_PASSWORD" \
      --mail-from "$1@lab.test" --mail-rcpt phone@lab.test --upload-file -
}
send ann "Ann Fischer" "Quarterly planning notes" "Hi, attached are my notes from today's planning session. Can we go through them on Thursday?"
send billing "Billing Team" "Your invoice for December" "Your invoice for December is ready. The amount will be charged on the 20th."
send ben "Ben Okafor" "Lunch on Friday?" "There is a new ramen place next to the office. Friday at 12:30?"
send it "IT Service Desk" "Scheduled maintenance this weekend" "The mail server is updated on Saturday between 06:00 and 06:15. No action is needed."
send clara "Clara Novak" "Photos from the trip" "The photos from the hiking trip are online now. The view from the summit was worth it!"
sleep 5   # let the queue deliver

docker compose --project-directory . -f lab/compose.device.yaml -f lab/compose.ui.yaml --env-file .device.env \
  run --rm -v "$ROOT/scripts/demo:/demo:ro" -v "$OUT:/out" ui sh -c '
    mkdir -p /tmp/ui && cp /ui/playwright.config.mjs /demo/demo.spec.mjs /tmp/ui/ && cd /tmp/ui &&
    npm init -y >/dev/null && npm i -s --no-audit --no-fund @playwright/test@1.65.1 &&
    npx playwright test --config playwright.config.mjs --retries 0 --output /out/results'

VIDEO=$(find "$OUT/results" -name '*.webm' | head -1)
[ -n "$VIDEO" ] || { echo "no video recorded" >&2; exit 1; }
ff() { docker run --rm -v "$OUT:/out" -v "$ROOT/assets/readme:/readme" linuxserver/ffmpeg:7.1.1 "$@"; }
REL="/out/${VIDEO#"$OUT"/}"
# 1080p MP4 (H.264) and a GIF: 1280 px, 8 fps at 1.6x speed, one shared palette.
ff -y -i "$REL" -c:v libx264 -pix_fmt yuv420p -crf 26 -preset slow -movflags +faststart -an /readme/demo.mp4
ff -y -i "$REL" -vf "setpts=PTS/1.6,fps=8,scale=1280:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=96:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle" /readme/demo.gif
[ -f "$OUT/calendar.png" ] && cp "$OUT/calendar.png" assets/readme/calendar.png
ls -la assets/readme/demo.mp4 assets/readme/demo.gif
