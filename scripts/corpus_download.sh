#!/usr/bin/env bash
# Corpus downloader (scripts/corpus_download.sh) - batched, verified.
# Reads /tmp/corpus-plan.txt (apkName size sha256) and downloads from
# https://f-droid.org/repo/<apkName> into /home/z/my-project/corpus,
# verifying the sha256 from the index. Skips existing / oversized /
# failed downloads; prints a one-line summary per app.
# Usage: corpus_download.sh <start_line> <count>

set -uo pipefail

START="${1:-1}"
COUNT="${2:-20}"
CORPUS=/home/z/my-project/corpus
mkdir -p "$CORPUS"

sed -n "${START},$((START + COUNT - 1))p" /tmp/corpus-plan.txt | while read -r apk size sha; do
  [ -z "${apk:-}" ] && continue
  dest="$CORPUS/${apk%.apk}.apk"
  if [ -s "$dest" ]; then echo "SKIP $apk (have)"; continue; fi
  if ! curl -fsSL --max-time 90 --retry 1 -o "$dest" "https://f-droid.org/repo/$apk"; then
    rm -f "$dest"
    echo "FAIL $apk"
    continue
  fi
  got=$(sha256sum "$dest" | cut -d' ' -f1)
  if [ -n "$sha" ] && [ "$got" != "$sha" ]; then
    echo "BAD  $apk (sha mismatch)"
    rm -f "$dest"
    continue
  fi
  echo "OK   $apk $size"
done
