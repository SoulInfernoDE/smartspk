#!/bin/bash
# Uploads packages to a nasdepot server. Settings come from the environment:
# NASDEPOT_URL, NASDEPOT_FILES (patterns, one per line), NASDEPOT_TOKEN (without it
# the workflow identifies itself) and NASDEPOT_ATTESTATION (optional).
set -euo pipefail
shopt -s nullglob globstar

: "${NASDEPOT_URL:?}" "${NASDEPOT_FILES:?}"
url=${NASDEPOT_URL%/}
token=${NASDEPOT_TOKEN:-}
case $url in
    https://*) ;;
    # Without https the token could be read on the way.
    http://127.0.0.1:* | http://localhost:*) ;;
    *) echo "::error::The address has to begin with https://"; exit 1 ;;
esac
if [ -z "$token" ] && { [ -z "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ] || [ -z "${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-}" ]; }; then
    echo "::error::There is neither a token nor the permission id-token: write."
    exit 1
fi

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
done <<<"$NASDEPOT_FILES"
if [ ${#files[@]} -eq 0 ]; then
    echo "::error::No file matches."
    exit 1
fi

# The token in use. A statement of the CI is valid for some minutes and for this
# server only, so every request gets one of its own.
credential() {
    if [ -n "$token" ]; then
        printf '%s' "$token"
        return
    fi
    printf 'header = "Authorization: Bearer %s"\n' "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" |
        curl --silent --show-error --fail --config - --proto '=https,http' --max-redirs 0 \
            --get --data-urlencode "audience=$url" "$ACTIONS_ID_TOKEN_REQUEST_URL" |
        sed -n 's/.*"value" *: *"\([A-Za-z0-9_.-]*\)".*/\1/p'
}

answer=$(mktemp)
trap 'rm -f "$answer"' EXIT
# send FILE PATH TYPE: the status. Secrets go through standard input: arguments are
# visible to everybody.
send() {
    local secret
    secret=$(credential) || secret=
    if [ -z "$secret" ]; then
        echo 000
        return
    fi
    [ -n "$token" ] || echo "::add-mask::$secret" >&2
    printf 'header = "Authorization: Bearer %s"\n' "$secret" |
        curl --silent --show-error --config - --proto '=https,http' --max-redirs 0 \
            --header "Content-Type: $3" --header 'Expect:' \
            --request POST --data-binary "@$1" --output "$answer" \
            --write-out '%{http_code}' "$url$2" || true
}
failed=0
report() {
    failed=1
    # One line and without anything that could be a workflow command.
    echo "::error::$1: $2 $(head -c 500 "$answer" | tr -d '\r\n%' | tr -s ':')"
}
for file in "${files[@]}"; do
    status=$(send "$file" /api/packages application/octet-stream)
    case $status in
        201 | 200) echo "$file: waits for its release." ;;
        *) report "$file" "$status"; continue ;;
    esac
    [ -n "${NASDEPOT_ATTESTATION:-}" ] || continue
    sum=$(sha256sum <"$file")
    status=$(send "$NASDEPOT_ATTESTATION" "/api/packages/${sum%% *}/attestation" application/json)
    case $status in
        200) echo "$file: attested." ;;
        *) report "$file (attestation)" "$status" ;;
    esac
done
exit "$failed"
