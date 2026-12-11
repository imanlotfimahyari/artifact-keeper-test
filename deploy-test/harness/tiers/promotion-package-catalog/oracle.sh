#!/usr/bin/env bash
# Drive native uploads and REST promotions to check each target's package catalog.
set -uo pipefail
: "${COMMON_SH:?}" "${BASE_URL:?}" "${DB_CONTAINER:?}" "${ADMIN_PASS:?}"
# shellcheck source=/dev/null
source "$COMMON_SH"
set +e

setup_workdir
W="$WORK_DIR"
prefix="pcc-${DTF_SLOT:-0}-$$"
image="proof"
package="promotion-proof"
version="1.2.3"

request() {
  curl -sS -o "$W/response" -w '%{http_code}' --max-time 45 "$@"
}

json_request() {
  request -H "$(auth_header)" -H 'Content-Type: application/json' "$@"
}

artifact_id() {
  docker exec "$DB_CONTAINER" psql -U registry -d artifact_registry -Atc \
    "SELECT a.id FROM artifacts a JOIN repositories r ON r.id = a.repository_id
     WHERE r.key = '$1' AND a.version = '$2' AND NOT a.is_deleted LIMIT 1"
}

digest_of() {
  printf 'sha256:%s\n' "$(sha256sum "$1" | cut -d' ' -f1)"
}

catalog_status() {
  request -H "$(auth_header)" "$BASE_URL/api/v1/packages?repository_key=$1"
}

catalog_has_version() {
  jq -e --arg name "$1" --arg version "$2" \
    'any(.items[]; .name == $name and .version == $version)' "$W/response" >/dev/null
}

setup_failed() {
  infra_fail "$1"
  end_suite
  exit $?
}

begin_suite "promotion-package-catalog"
auth_admin
begin_test "SETUP: native source uploads are cataloged and destination catalogs are empty"
for format in docker pypi cargo; do
  create_repo "$prefix-$format-src" "$format" staging || setup_failed "create $format source"
  create_local_repo "$prefix-$format-dst" "$format" || setup_failed "create $format destination"
  status="$(catalog_status "$prefix-$format-dst")"
  [[ "$status" == 200 ]] && jq -e '.items == []' "$W/response" >/dev/null \
    || setup_failed "$format destination did not start with an empty catalog (HTTP $status)"
done

printf '{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}' > "$W/config"
cfg_digest="$(digest_of "$W/config")"
jq -nc --arg digest "$cfg_digest" --argjson size "$(wc -c < "$W/config")" \
  '{schemaVersion:2,mediaType:"application/vnd.oci.image.manifest.v1+json",
    config:{mediaType:"application/vnd.oci.image.config.v1+json",digest:$digest,size:$size},layers:[]}' \
  > "$W/manifest"
status="$(request -u "${ADMIN_USER:-admin}:$ADMIN_PASS" -X POST -H 'Content-Type: application/octet-stream' \
  --data-binary "@$W/config" "$BASE_URL/v2/$prefix-docker-src/$image/blobs/uploads/?digest=$cfg_digest")"
[[ "$status" == 201 ]] || setup_failed "OCI configuration upload returned HTTP $status"
status="$(request -u "${ADMIN_USER:-admin}:$ADMIN_PASS" -X PUT \
  -H 'Content-Type: application/vnd.oci.image.manifest.v1+json' --data-binary "@$W/manifest" \
  "$BASE_URL/v2/$prefix-docker-src/$image/manifests/$version")"
[[ "$status" == 201 ]] || setup_failed "OCI manifest upload returned HTTP $status"

wheel="$W/promotion_proof-$version-py3-none-any.whl"
python3 - "$wheel" "$package" "$version" <<'PY' || setup_failed "build PyPI fixture"
import sys
import zipfile

path, name, version = sys.argv[1:]
dist = f"promotion_proof-{version}.dist-info"
with zipfile.ZipFile(path, "w") as archive:
    archive.writestr("promotion_proof/__init__.py", "")
    archive.writestr(f"{dist}/METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
    archive.writestr(f"{dist}/WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
    archive.writestr(f"{dist}/RECORD", "")
PY
status="$(request -u "${ADMIN_USER:-admin}:$ADMIN_PASS" -X POST "$BASE_URL/pypi/$prefix-pypi-src/" \
  -F ':action=file_upload' -F 'protocol_version=1' -F 'metadata_version=2.1' \
  -F "name=$package" -F "version=$version" -F 'filetype=bdist_wheel' -F 'pyversion=py3' \
  -F "sha256_digest=$(sha256sum "$wheel" | cut -d' ' -f1)" \
  -F "content=@$wheel;type=application/octet-stream")"
[[ "$status" == 200 || "$status" == 201 ]] || setup_failed "PyPI upload returned HTTP $status"

crate="$package-$version"
mkdir -p "$W/$crate/src"
printf '[package]\nname = "%s"\nversion = "%s"\nedition = "2021"\n' "$package" "$version" > "$W/$crate/Cargo.toml"
: > "$W/$crate/src/lib.rs"
tar -czf "$W/proof.crate" -C "$W" "$crate" || setup_failed "build Cargo archive"
python3 - "$W" "$package" "$version" <<'PY' || setup_failed "build Cargo publish fixture"
import json
import sys
from pathlib import Path

directory, name, version = sys.argv[1:]
root = Path(directory)
metadata = json.dumps({"name": name, "vers": version, "deps": [], "features": {},
                       "authors": ["DTF"], "description": "Catalog proof", "license": "MIT"}).encode()
crate = (root / "proof.crate").read_bytes()
(root / "cargo-publish").write_bytes(len(metadata).to_bytes(4, "little") + metadata
                                     + len(crate).to_bytes(4, "little") + crate)
PY
# The native Cargo endpoint accepts the same admin bearer token as the REST API.
status="$(request -X PUT -H "$(auth_header)" -H 'Content-Type: application/octet-stream' \
  --data-binary "@$W/cargo-publish" "$BASE_URL/cargo/$prefix-cargo-src/api/v1/crates/new")"
[[ "$status" == 200 || "$status" == 201 ]] || setup_failed "Cargo publish returned HTTP $status"

for format in docker pypi cargo; do
  name="$package"
  [[ "$format" != docker ]] || name="$image"
  status="$(catalog_status "$prefix-$format-src")"
  [[ "$status" == 200 ]] && catalog_has_version "$name" "$version" \
    || setup_failed "$format source catalog is missing the fixture (HTTP $status)"
done

approval_user="pcc-approver-$$"
approval_pass="Pcc-fixture-${DTF_SLOT:-0}-$$-Aa!"
create_dedicated_admin "$approval_user" "$approval_pass" >/dev/null || setup_failed "create second approver"
approval_token="$(login_as "$approval_user" "$approval_pass")"
[[ -n "$approval_token" ]] || setup_failed "sign in second approver"
pass

check_catalog() {
  local repo="$1" name="$2" status
  status="$(catalog_status "$repo")"
  if [[ "$status" != 200 ]]; then
    infra_fail "destination catalog returned HTTP $status"
  elif catalog_has_version "$name" "$version"; then
    pass
  else
    fail "promoted version missing from destination catalog" "$repo did not list $name $version"
  fi
}

begin_test "FIX #7002: the destination catalog lists the tag after a single OCI promotion"
artifact="$(artifact_id "$prefix-docker-src" "$version")"
[[ -n "$artifact" ]] || setup_failed "resolve OCI source artifact"
status="$(json_request -X POST -d "{\"target_repository\":\"$prefix-docker-dst\",\"skip_policy_check\":true}" \
  "$BASE_URL/api/v1/promotion/repositories/$prefix-docker-src/artifacts/$artifact/promote")"
[[ "$status" == 200 ]] && jq -e '.promoted == true' "$W/response" >/dev/null \
  || setup_failed "OCI promotion did not complete (HTTP $status)"
check_catalog "$prefix-docker-dst" "$image"

begin_test "FIX #7002: the destination catalog lists the version after a bulk PyPI promotion"
artifact="$(artifact_id "$prefix-pypi-src" "$version")"
[[ -n "$artifact" ]] || setup_failed "resolve PyPI source artifact"
status="$(json_request -X POST \
  -d "{\"target_repository\":\"$prefix-pypi-dst\",\"skip_policy_check\":true,\"artifact_ids\":[\"$artifact\"]}" \
  "$BASE_URL/api/v1/promotion/repositories/$prefix-pypi-src/promote")"
[[ "$status" == 200 ]] && jq -e '.promoted == 1' "$W/response" >/dev/null \
  || setup_failed "PyPI promotion did not complete (HTTP $status)"
check_catalog "$prefix-pypi-dst" "$package"

begin_test "FIX #7002: the destination catalog lists the version after an approved Cargo promotion"
artifact="$(artifact_id "$prefix-cargo-src" "$version")"
[[ -n "$artifact" ]] || setup_failed "resolve Cargo source artifact"
status="$(json_request -X POST \
  -d "{\"source_repository\":\"$prefix-cargo-src\",\"target_repository\":\"$prefix-cargo-dst\",\"skip_policy_check\":true,\"artifact_id\":\"$artifact\"}" \
  "$BASE_URL/api/v1/approval/request")"
approval_id="$(jq -r '.id // empty' "$W/response")"
[[ "$status" == 2* && -n "$approval_id" ]] || setup_failed "Cargo promotion approval request returned HTTP $status"
status="$(request -H "Authorization: Bearer $approval_token" -H 'Content-Type: application/json' \
  -X POST -d '{"notes":"DTF catalog proof","skip_policy_check":true}' \
  "$BASE_URL/api/v1/approval/$approval_id/approve")"
[[ "$status" == 2* && -n "$(artifact_id "$prefix-cargo-dst" "$version")" ]] \
  || setup_failed "approved Cargo promotion did not complete (HTTP $status)"
check_catalog "$prefix-cargo-dst" "$package"
end_suite
