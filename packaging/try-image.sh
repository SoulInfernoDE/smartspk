#!/bin/sh
# Tries a container image the way people use it:
#   packaging/try-image.sh IMAGE FILE.spk
# Fails if it does not start, answer, or stop, with and without a configuration.
set -eu

image=${1:?image}
spk=${2:?SPK file}
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
name="nasdepot-try-$$"
trap 'docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
mkdir "$work/packages"
cp "$spk" "$work/packages/try.spk"
cp "$root/deploy/docker/nasdepot.toml" "$work/nasdepot.toml"
chmod 755 "$work" "$work/packages"
chmod 644 "$work/packages/try.spk" "$work/nasdepot.toml"

fail() {
    echo "try-image: $1" >&2
    docker logs "$name" >&2 2>&1 || true
    exit 1
}

start() {
    docker rm -f "$name" >/dev/null 2>&1 || true
    docker run -d --name "$name" --read-only --cap-drop ALL --network bridge \
        --security-opt no-new-privileges:true --user 65532:65532 --memory 128m \
        -v "$work/packages:/packages:ro" "$@" >/dev/null
    for _ in 1 2 3 4 5 6 7 8 9 10; do
        if docker exec "$name" /nasdepot healthcheck 2>/dev/null; then return 0; fi
        sleep 1
    done
    fail "does not answer: $*"
}

stop() {
    docker stop -t 15 "$name" >/dev/null
    [ "$(docker inspect -f '{{.State.ExitCode}}' "$name")" = 0 ] || fail "does not stop cleanly"
}

[ "$(docker inspect -f '{{.Config.User}}' "$image")" = 65532:65532 ] || fail "runs as root"
[ "$(docker inspect -f '{{.Config.Healthcheck}}' "$image")" = "<nil>" ] || fail "has a health check"
docker run --rm "$image" --version
docker run --rm --network none -v "$work/packages:/packages:ro" "$image" lint /packages/try.spk

# Without a configuration it starts, and nobody outside can connect.
start "$image"
docker logs "$name" 2>&1 | grep -q "nasdepot.toml" || fail "does not mention the missing file"
ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$name")
if curl -s -m 3 -o /dev/null "http://$ip:8080/healthz"; then fail "is open without a configuration"; fi
stop

# With the settings on the command line.
start -p 127.0.0.1:18085:8080 "$image" serve /packages --listen 0.0.0.0:8080 \
    --public --public-url http://127.0.0.1:18085
list=$(curl -s -m 5 "http://127.0.0.1:18085/?arch=kvmx64&build=90080&major=7&minor=4")
echo "$list" | grep -q '"link"' || fail "offers nothing: $list"
link=$(echo "$list" | sed -E 's/.*"link":"([^"]*)".*/\1/')
curl -s -m 5 "$link" | cmp - "$work/packages/try.spk" || fail "delivers another file"
stop

# With the example configuration of the compose file.
start -p 127.0.0.1:18085:8080 -v "$work/nasdepot.toml:/etc/nasdepot/nasdepot.toml:ro" "$image"
curl -s -m 5 "http://127.0.0.1:18085/?arch=kvmx64&build=90080&major=7&minor=4" \
    | grep -q "https://packages.example.com/dl/" || fail "ignores its configuration"
stop
# With a data folder: adding, withdrawing, and a restart without reading again.
mkdir -m 700 "$work/data"
docker run --rm --user 0:0 -v "$work:/work" --entrypoint /bin/chown alpine:3 65532:65532 /work/data
data() {
    start -p 127.0.0.1:18085:8080 -v "$work/data:/data" -e NASDEPOT_DATA=/data \
        -v "$work/uploads.toml:/etc/nasdepot/nasdepot.toml:ro" "$image" serve
}
cat > "$work/uploads.toml" <<'TOML'
listen = "0.0.0.0:8080"
public = true
public_url = "http://127.0.0.1:18085"
[uploads]
enabled = true
allow_http = true
[statistics]
enabled = true
[metrics]
listen = "127.0.0.1:9100"
TOML
chmod 644 "$work/uploads.toml"
feed() {
    curl -s -m 5 "http://127.0.0.1:18085/?arch=kvmx64&build=90080&major=7&minor=4"
}
data
package=$(docker exec "$name" /nasdepot inspect --format json /packages/try.spk | sed -E 's/.*"package":"([^"]*)".*/\1/')
token=$(docker exec "$name" /nasdepot token create ci --right upload --package "$package" 2>/dev/null)
upload() {
    NASDEPOT_URL=http://127.0.0.1:18085 NASDEPOT_TOKEN=$1 \
        NASDEPOT_FILES="$work/packages/*.spk" "$root/actions/upload/upload.sh"
}
if upload nasdepot_wrong; then fail "accepts a wrong token"; fi
upload "$token" || fail "refuses an upload"
if feed | grep -q '"link"'; then fail "offers what nobody released"; fi
version=$(docker exec "$name" /nasdepot waiting --format json | sed -E 's/.*"version":"([^"]*)".*/\1/')
docker exec "$name" /nasdepot approve "$package" "$version"
for _ in 1 2 3 4 5 6 7 8 9 10; do
    if feed | grep -q '"link"'; then break; fi
    sleep 1
done
feed | grep -q '"link"' || fail "does not offer what was stored"
docker exec "$name" /nasdepot verify
page=$(curl -s -m 5 -H "Accept: text/html" "http://127.0.0.1:18085/p/$package?lang=en")
echo "$page" | grep -q "$version" || fail "has no page for the package"
link=$(feed | sed -E 's/.*"link":"([^"]*)".*/\1/')
curl -s -m 5 -o /dev/null "$link"
metrics=$(docker run --rm --network "container:$name" alpine:3 wget -q -O - http://127.0.0.1:9100/metrics)
echo "$metrics" | grep -q '^nasdepot_downloads_total 1$' || fail "has no metrics: $metrics"
stop
data
feed | grep -q '"link"' || fail "forgets what was stored"
docker exec "$name" /nasdepot stats --format json | grep -q '"count":1' || fail "forgets what was counted"
link=$(feed | sed -E 's/.*"link":"([^"]*)".*/\1/')
curl -s -m 5 "$link" | cmp - "$work/packages/try.spk" || fail "delivers another stored file"
stop
docker run --rm --user 0:0 -v "$work:/work" --entrypoint /bin/rm alpine:3 -rf /work/data
echo "try-image: $image works."
