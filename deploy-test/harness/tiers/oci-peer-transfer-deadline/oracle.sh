#!/usr/bin/env bash
# Push an ordinary OCI image through Artifact Keeper's real peer worker and
# compare the manifest and layer served by the receiving instance.
set -uo pipefail
: "${COMMON_SH:?}" "${BASE_URL:?}" "${DB_CONTAINER:?}" "${TRIVY_PORT:?}" "${ADMIN_PASS:?}"
# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

setup_workdir
W="$WORK_DIR"
A="$BASE_URL"
B="http://127.0.0.1:$TRIVY_PORT"
key="ocidl-${DTF_SLOT:-0}-$$"
auth="${ADMIN_USER:-admin}:$ADMIN_PASS"
image="proof"

request() {
  curl -sS -o "$W/response" -w '%{http_code}' --max-time 25 -u "$auth" "$@"
}

digest_of() {
  printf 'sha256:%s\n' "$(sha256sum "$1" | cut -d' ' -f1)"
}

db_a() {
  docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -Atc "$1"
}

setup_failed() {
  infra_fail "$1"
  end_suite
  exit $?
}

begin_suite "oci-peer-transfer-deadline"
auth_admin
begin_test "SETUP: two hosted OCI repositories and a push subscription over the paced link"
create_local_repo "$key" docker || setup_failed "create sender repository"
status="$(request -X POST -H 'Content-Type: application/json' \
  -d "{\"key\":\"$key\",\"name\":\"$key\",\"format\":\"docker\",\"repo_type\":\"local\",\"is_public\":true}" \
  "$B/api/v1/repositories")"
[[ "$status" == 2* ]] || setup_failed "create receiving repository returned HTTP $status"
repo_id="$(db_a "SELECT id FROM repositories WHERE key = '$key'")"
[[ -n "$repo_id" ]] || setup_failed "resolve sender repository"
status="$(request -X POST -H 'Content-Type: application/json' \
  -d "{\"name\":\"$key-peer\",\"scopes\":[\"*\"]}" "$B/api/v1/auth/tokens")"
peer_token="$(jq -r '.token // empty' "$W/response")"
[[ "$status" == 2* && -n "$peer_token" ]] || setup_failed "mint receiving peer token"
status="$(request -X POST -H 'Content-Type: application/json' \
  -d "$(jq -nc --arg name "$key-peer" --arg token "$peer_token" \
      '{name:$name,endpoint_url:"http://oci-paced-link:8080",api_key:$token}')" "$A/api/v1/peers")"
peer_id="$(jq -r '.id // empty' "$W/response")"
[[ "$status" == 2* && -n "$peer_id" ]] || setup_failed "register paced peer (HTTP $status)"
db_a "UPDATE peer_instances SET status='online', last_heartbeat_at=NOW(), backoff_until=NULL WHERE id='$peer_id'" >/dev/null \
  || setup_failed "set disposable peer available for this proof"
status="$(request -X POST -H 'Content-Type: application/json' \
  -d "{\"repository_id\":\"$repo_id\",\"sync_enabled\":true,\"replication_mode\":\"push\"}" \
  "$A/api/v1/peers/$peer_id/repositories")"
[[ "$status" == 2* ]] || setup_failed "subscribe peer (HTTP $status)"
pass

push_image() {
  local tag="$1" size="$2" status file
  head -c "$size" /dev/urandom > "$W/$tag.layer"
  local layer
  layer="$(digest_of "$W/$tag.layer")"
  printf '{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":["%s"]}}' "$layer" > "$W/$tag.config"
  local config
  config="$(digest_of "$W/$tag.config")"
  jq -nc --arg layer "$layer" --arg config "$config" --argjson size "$size" \
    --argjson cfgsize "$(wc -c < "$W/$tag.config")" \
    '{schemaVersion:2,mediaType:"application/vnd.oci.image.manifest.v1+json",
      config:{mediaType:"application/vnd.oci.image.config.v1+json",digest:$config,size:$cfgsize},
      layers:[{mediaType:"application/vnd.oci.image.layer.v1.tar",digest:$layer,size:$size}]}' \
    > "$W/$tag.manifest"
  for file in "$W/$tag.layer" "$W/$tag.config"; do
    status="$(request -X POST -H 'Content-Type: application/octet-stream' --data-binary "@$file" \
      "$A/v2/$key/$image/blobs/uploads/?digest=$(digest_of "$file")")"
    [[ "$status" == 201 ]] || setup_failed "$tag source blob upload returned HTTP $status"
  done
  status="$(request -X PUT -H 'Content-Type: application/vnd.oci.image.manifest.v1+json' \
    --data-binary "@$W/$tag.manifest" "$A/v2/$key/$image/manifests/$tag")"
  [[ "$status" == 201 ]] || setup_failed "$tag source manifest upload returned HTTP $status"
}

wait_for_delivery() {
  local tag="$1" deadline=$((SECONDS + 100)) status
  while (( SECONDS < deadline )); do
    status="$(request -H 'Accept: application/vnd.oci.image.manifest.v1+json' "$B/v2/$key/$image/manifests/$tag")"
    if [[ "$status" == 200 ]] && cmp -s "$W/$tag.manifest" "$W/response"; then
      status="$(request "$B/v2/$key/$image/blobs/$(digest_of "$W/$tag.layer")")"
      if [[ "$status" == 200 ]] && cmp -s "$W/$tag.layer" "$W/response"; then
        local completed
        completed="$(db_a "SELECT count(*) FROM sync_tasks t JOIN artifacts a ON a.id=t.artifact_id
          WHERE t.peer_instance_id='$peer_id' AND a.repository_id='$repo_id'
            AND a.path='v2/$image/manifests/$tag' AND t.status='completed'")"
        [[ "$completed" == 1 ]] && return 0
      fi
    fi
    sleep 2
  done
  return 1
}

begin_test "CONTROL: a small OCI image reaches the receiving peer over the same subscription"
push_image small 8192
wait_for_delivery small || setup_failed "small image failed to replicate over the fixture link"
pass

begin_test "FIX #7034: an OCI upload that keeps progressing beyond the ordinary request deadline is replicated intact"
# 384 KiB at 32 KiB/s takes at least 12 seconds on the link, exceeding the
# receiver's 3-second ordinary request deadline with continuous progress.
push_image paced 393216
if wait_for_delivery paced; then
  pass
else
  fail "paced OCI image failed to replicate" "Receiving peer did not serve matching manifest and layer bytes within 100 seconds."
fi
end_suite
