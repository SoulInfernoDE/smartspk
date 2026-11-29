#!/bin/bash
# Uploads packages to a smartspk server. Settings come from the environment:
# SMARTSPK_URL, SMARTSPK_TOKEN and SMARTSPK_FILES (patterns, one per line).
set -euo pipefail
shopt -s nullglob globstar

: "${SMARTSPK_URL:?}" "${SMARTSPK_TOKEN:?}" "${SMARTSPK_FILES:?}"
case $SMARTSPK_URL in
    https://*) ;;
    # Without https the token could be read on the way.
    http://127.0.0.1:* | http://localhost:*) ;;
    *) echo "::error::The address has to begin with https://"; exit 1 ;;
esac

files=()
while IFS= read -r pattern; do
    pattern=${pattern#"${pattern%%[![:space:]]*}"}
    pattern=${pattern%"${pattern##*[![:space:]]}"}
    [ -n "$pattern" ] || continue
    IFS=
    # Only file names are expanded here, nothing is split and nothing is run.
    # shellcheck disable=SC2206
    found=($pattern)
    unset IFS
    for file in "${found[@]}"; do
        [ -f "$file" ] && files+=("$file")
    done
done <<<"$SMARTSPK_FILES"
if [ ${#files[@]} -eq 0 ]; then
    echo "::error::No file matches."
    exit 1
fi

answer=$(mktemp)
trap 'rm -f "$answer"' EXIT
failed=0
for file in "${files[@]}"; do
    # The token goes through standard input: arguments are visible to everybody.
    status=$(printf 'header = "Authorization: Bearer %s"\n' "$SMARTSPK_TOKEN" |
        curl --silent --show-error --config - --proto '=https,http' --max-redirs 0 \
            --header 'Content-Type: application/octet-stream' --header 'Expect:' \
            --request POST --data-binary "@$file" --output "$answer" \
            --write-out '%{http_code}' "${SMARTSPK_URL%/}/api/packages") || status=000
    case $status in
        201 | 200) echo "$file: waits for its release." ;;
        *)
            failed=1
            # One line and without anything that could be a workflow command.
            text=$(head -c 500 "$answer" | tr -d '\r\n%' | tr -s ':')
            echo "::error::$file: $status $text"
            ;;
    esac
done
exit "$failed"
