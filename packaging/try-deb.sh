#!/bin/sh
# Tries a .deb under systemd on a distribution, in a throw-away container:
#   packaging/try-deb.sh IMAGE FILE.deb FILE.spk [OLD.deb]
# With OLD.deb, that one is installed and running first. Needs docker and may
# start privileged containers. SMARTSPK_REQUIRE=landlock makes a missing file
# sandbox an error.
set -eu

image=${1:?image}
deb=${2:?.deb}
spk=${3:?SPK file}
old=${4:-}
name="smartspk-deb-$$"
work=$(mktemp -d)
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; docker rmi -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

cat > "$work/Dockerfile" <<DOCKERFILE
FROM $image
RUN apt-get update -q && apt-get install -qy --no-install-recommends systemd systemd-sysv curl procps openssl ca-certificates
CMD ["/sbin/init"]
DOCKERFILE
docker build --tag "$name" "$work" >"$work/build.log" 2>&1 || { cat "$work/build.log" >&2; exit 1; }
docker run -d --name "$name" --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
    --tmpfs /run --tmpfs /tmp "$name" >/dev/null
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    if docker exec "$name" systemctl is-active --quiet basic.target; then break; fi
    sleep 1
done
docker cp "$deb" "$name:/root/new.deb"
docker cp "$spk" "$name:/root/try.spk"
if [ -n "$old" ]; then docker cp "$old" "$name:/root/old.deb"; fi

docker exec -i -e "REQUIRE=${SMARTSPK_REQUIRE:-}" "$name" sh -eu <<'INSIDE'
fail() {
    echo "try-deb: $1" >&2
    journalctl -u smartspk -u smartspk-mcp --no-pager 2>/dev/null | tail -n 40 >&2
    exit 1
}
mcp() {
    printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"try","version":"1"}}}' \
        '{"jsonrpc":"2.0","method":"notifications/initialized"}' \
        '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"lint_package","arguments":{"file":"try.spk"}}}' \
        | (cat; sleep 2) | timeout 10 smartspk mcp-connect /run/smartspk/mcp.sock | grep -q '"id":2.*"result"'
}
list() {
    curl -s -m 5 "http://127.0.0.1:8080/?arch=kvmx64&build=90080&major=7&minor=4"
}
wait_for() {
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        if "$@"; then return 0; fi
        sleep 0.5
    done
    return 1
}
offered() { list | grep -q '"link"'; }

mkdir -p /srv/spk /etc/smartspk /etc/systemd/system/smartspk-mcp.service.d
cp /root/try.spk /srv/spk/try.spk
chmod 755 /srv/spk
chmod 644 /srv/spk/try.spk
printf 'folder = "/srv/spk"\nlisten = "127.0.0.1:8080"\n' > /etc/smartspk/smartspk.toml
printf '[Service]\nEnvironment=SMARTSPK_MCP_ROOT=/srv/spk\nEnvironment=SMARTSPK_MCP_USER=0\n' \
    > /etc/systemd/system/smartspk-mcp.service.d/try.conf
before=
if [ -f /root/old.deb ]; then
    dpkg -i /root/old.deb
    systemctl daemon-reload
    systemctl enable --now smartspk.service smartspk-mcp.socket
    wait_for offered || fail "the old version offers nothing"
    mcp || fail "MCP of the old version does not answer"
    before=$(systemctl show smartspk-mcp -p MainPID --value)
fi

dpkg -i /root/new.deb
systemctl daemon-reload
if [ -z "$before" ]; then systemctl enable --now smartspk.service smartspk-mcp.socket; fi
wait_for offered || fail "offers nothing"
mcp || fail "MCP does not answer"
if [ -n "$before" ]; then
    [ "$(systemctl show smartspk-mcp -p MainPID --value)" != "$before" ] || fail "MCP still runs the old version"
fi
pid=$(systemctl show smartspk -p MainPID --value)
[ "$(ps -o user= -p "$pid")" = smartspk ] || fail "runs as another user"
[ "$(readlink "/proc/$pid/exe")" = /usr/bin/smartspk ] || fail "still runs the old version"

# Both layers of the sandbox, as far as the kernel has them.
for unit in smartspk smartspk-mcp; do
    log=$(journalctl _PID="$(systemctl show "$unit" -p MainPID --value)" --no-pager)
    echo "$log" | grep -q "System call filter: active" || fail "$unit: no system call filter"
    case ",$REQUIRE," in
        *,landlock,*) echo "$log" | grep -qE "File sandbox \(Landlock\): (active|partly)" || fail "$unit: no file sandbox" ;;
    esac
done

# The storage, its owner, and nobody else.
cp /root/try.spk /tmp/try.spk
chmod 644 /tmp/try.spk
rm /srv/spk/try.spk
# Through the interface for uploads, with the service writing.
printf '\n[uploads]\nenabled = true\n' >> /etc/smartspk/smartspk.toml
admin() { runuser -u smartspk -- smartspk "$@" --data /var/lib/smartspk; }
package=$(smartspk inspect --format json /tmp/try.spk | sed -E 's/.*"package":"([^"]*)".*/\1/')
admin token create ci --right upload --package "$package" > /root/token
systemctl restart smartspk
wait_for curl -s -o /dev/null -m 5 http://127.0.0.1:8080/ || fail "does not come back"
upload() {
    curl -s -m 60 -o /root/answer -w '%{http_code}' -H "Authorization: Bearer $1" \
        --data-binary @/tmp/try.spk http://127.0.0.1:8080/api/packages
}
[ "$(upload smartspk_wrong)" = 401 ] || fail "accepts a wrong token"
[ "$(upload "$(cat /root/token)")" = 201 ] || fail "refuses an upload: $(cat /root/answer)"
if offered; then fail "offers what nobody released"; fi
admin approve "$package" "$(sed -E 's/.*"version":"([^"]*)".*/\1/' /root/answer)"
wait_for offered || fail "does not offer what was released"
[ "$(upload "$(cat /root/token)")" = 409 ] || fail "accepts a version twice"
admin add /tmp/try.spk
# Asking another server takes names, TLS and the sandbox of the process for it. Any
# answer of the server will do; it may have had enough of these questions.
printf '\n[imports]\nenabled = true\nevery_minutes = 0\n' >> /etc/smartspk/smartspk.toml
admin source add try --kind github --repository SoulInfernoDE/smartspk --package "$package" > /root/hook
systemctl restart smartspk
wait_for offered || fail "does not come back with imports"
asked=$(admin source check try || true)
echo "$asked" | grep -qE "Nothing new|answers with" || fail "cannot ask another server: $asked"
signature=$(printf '{}' | openssl dgst -sha256 -hmac "$(cat /root/hook)" | sed 's/.* //')
hook() {
    curl -s -m 20 -o /dev/null -w '%{http_code}' -H "X-Hub-Signature-256: sha256=$1" \
        --data '{}' http://127.0.0.1:8080/api/hooks/try
}
[ "$(hook "$(echo "$signature" | tr 0-9a-f 1-9a-f0)")" = 401 ] || fail "accepts a wrong signature"
[ "$(hook "$signature")" = 202 ] || fail "refuses a webhook"
sleep 8
if journalctl -u smartspk --no-pager | grep -E "try could not be asked" | grep -v "answers with"; then
    fail "the service cannot ask another server"
fi
# Pages, statistics and metrics, also with everything the unit forbids.
printf '\n[statistics]\nenabled = true\n[metrics]\nlisten = "127.0.0.1:9100"\n' >> /etc/smartspk/smartspk.toml
systemctl restart smartspk
wait_for offered || fail "does not come back with statistics"
curl -s -m 5 -H "Accept: text/html" "http://127.0.0.1:8080/p/$package" | grep -q "SHA-256" || fail "has no page for the package"
curl -s -m 60 -o /dev/null "$(list | sed -E 's/.*"link":"([^"]*)".*/\1/')"
curl -s -m 5 http://127.0.0.1:9100/metrics | grep -q '^smartspk_downloads_total 1$' || fail "has no metrics"
systemctl stop smartspk
admin stats --format json | grep -q '"count":1' || fail "does not keep what was counted"
systemctl start smartspk
wait_for offered || fail "does not come back after counting"
runuser -u smartspk -- smartspk verify --data /var/lib/smartspk
if smartspk list --data /var/lib/smartspk; then fail "root writes into the data folder"; fi
[ "$(stat -c '%a %U' /var/lib/smartspk)" = "700 smartspk" ] || fail "the data folder is open"

systemctl restart smartspk
wait_for offered || fail "forgets what was stored"
systemctl reload smartspk
sleep 1
offered || fail "does not survive a reload"
systemctl stop smartspk
[ "$(systemctl show smartspk -p Result --value)" = success ] || fail "does not stop cleanly"
if journalctl -u smartspk --no-pager | grep -qi "sigkill"; then fail "had to be killed"; fi

dpkg -r smartspk
[ -f /var/lib/smartspk/smartspk.db ] || fail "removing deletes the stored packages"
INSIDE
echo "try-deb: $image works${old:+, also as an update}."
