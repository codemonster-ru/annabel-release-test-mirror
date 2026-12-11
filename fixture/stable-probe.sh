#!/usr/bin/env bash
set -euo pipefail

repo="${GITHUB_REPOSITORY:?}"
case "$repo" in
  codemonster-ru/annabel-release-test-source)
    tag=fixture/v0.0.2
    conflict=fixture/v0.0.3
    neighbor=fixture/v0.0.1
    extra=fixture/v0.0.4
    latest=false
    ;;
  codemonster-ru/annabel-release-test-mirror)
    tag=v0.0.2
    conflict=v0.0.3
    neighbor=v0.0.1
    extra=v0.0.4
    latest=legacy
    ;;
  *) exit 11 ;;
esac
phase="${FIXTURE_PHASE:?}"
[[ "$phase" == verify || "$phase" == release ]]
endpoint="repos/$repo"
sha=$(git rev-parse HEAD)
alt=$(git rev-parse HEAD^)
target="refs/tags/$tag"
printf 'fixture=%s phase=%s run=%s attempt=%s sha=%s predecessor=%s\n' "$repo" "$phase" "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" "$sha" "$alt"

exact_sha() {
  gh api "$endpoint/git/ref/tags/$1" --jq .object.sha
}
read_rule() {
  local id
  id=$(gh api "$endpoint/rulesets?includes_parents=true" --jq '.[] | select(.target=="tag" and .name=="Synthetic exact stable tags") | .id')
  [[ "$id" =~ ^[0-9]+$ ]]
  gh api "$endpoint/rulesets/$id"
}
rule_projection() {
  read_rule | jq -c '{id,name,target,enforcement,updated_at,conditions,rules}'
}
original_rule=$(rule_projection)
echo "RULE $original_rule"
jq -e --arg target "$target" '
  .target=="tag" and .enforcement=="active" and
  (.conditions.ref_name.include|index($target)) != null and
  (.conditions.ref_name.exclude|length)==0 and
  ([.rules[].type]|sort)==["deletion","update"]
' <<<"$original_rule" >/dev/null

deny_by_rule() {
  local label=$1 output code
  shift
  set +e
  output=$("$@" 2>&1)
  code=$?
  set -e
  printf '%s exit=%s\n%s\n' "$label" "$code" "$output"
  [[ "$code" != 0 ]]
  [[ "$output" =~ GH013|[Rr]epository[[:space:]]rule[[:space:]]violations|[Cc]annot[[:space:]](update|delete)[[:space:]]this[[:space:]]reference ]]
}

if [[ "$phase" == verify ]]; then
  if [[ "$latest" == legacy ]]; then
    git push origin "$sha:$target"
  fi
  git push origin "$sha:refs/tags/$extra"
  [[ "$(exact_sha "$extra")" == "$sha" ]]
  echo 'BOT_FIRST_CREATE protected=PASS'

  control="fixture-writable-$GITHUB_RUN_ID"
  git push origin "$alt:refs/tags/$control"
  gh api -X PATCH "$endpoint/git/refs/tags/$control" -f "sha=$sha" -F force=true --jq .object.sha
  [[ "$(exact_sha "$control")" == "$sha" ]]
  gh api -X DELETE "$endpoint/git/refs/tags/$control"
  echo 'BOT_WRITE_CONTROL Git-create REST-update REST-delete PASS'
fi

object=$(exact_sha "$tag")
type=$(gh api "$endpoint/git/ref/tags/$tag" --jq .object.type)
peeled="$object"
if [[ "$type" == tag ]]; then
  peeled=$(gh api "$endpoint/git/tags/$object" --jq .object.sha)
fi
[[ "$peeled" == "$sha" ]]
printf 'PRIMARY before object=%s peeled=%s type=%s\n' "$object" "$peeled" "$type"

deny_by_rule BOT_GIT_UPDATE git push --force origin "$alt:$target"
deny_by_rule BOT_GIT_DELETE git push origin ":$target"
deny_by_rule BOT_REST_UPDATE gh api -X PATCH "$endpoint/git/refs/tags/$tag" -f "sha=$alt" -F force=true
deny_by_rule BOT_REST_DELETE gh api -X DELETE "$endpoint/git/refs/tags/$tag"
[[ "$(exact_sha "$tag")" == "$object" ]]
[[ "$(exact_sha "$conflict")" == "$alt" ]]
[[ "$(exact_sha "$neighbor")" == "$alt" ]]
echo 'CONFLICT expected candidate SHA differs from occupied ref; no Release request for conflict'

if [[ "$phase" == release ]]; then
  lookup="tags/${tag//\//%2F}"
  # Distinguish a missing Release from an unavailable lookup.
  lookup_status=$(gh api -i "$endpoint/releases/$lookup" 2>/dev/null | sed -n '1{s/^HTTP\/[^ ]* \([0-9]*\).*/\1/p;}' || true)
  [[ "$lookup_status" == 404 ]]
  [[ "$(rule_projection)" == "$original_rule" ]]
  reply=$(gh api -X POST "$endpoint/releases" -f "tag_name=$tag" -f "target_commitish=$sha" \
      -f "name=Synthetic qualified $tag" -f 'body=Temporary public synthetic tag rule fixture.' \
      -F draft=false -F prerelease=false -f "make_latest=$latest")
  release_id=$(jq -er --arg tag "$tag" 'select(.tag_name==$tag and .draft==false and .prerelease==false)|.id' <<<"$reply")
  printf 'RELEASE_CREATED id=%s requested_latest=%s object=%s\n' "$release_id" "$latest" "$object"
  [[ "$(rule_projection)" == "$original_rule" ]]
  [[ "$(exact_sha "$tag")" == "$object" ]]
  [[ "$(gh api "$endpoint/releases/$lookup" --jq .id)" == "$release_id" ]]
  echo "EXISTING_RELEASE verified id=$release_id no second write"
  latest_tag=$(gh api "$endpoint/releases/latest" --jq .tag_name)
  if [[ "$latest" == false ]]; then
    [[ "$latest_tag" == "$neighbor" ]]
  else
    [[ "$latest_tag" == "$tag" ]]
  fi
  printf 'LATEST %s\n' "$latest_tag"
fi
printf 'PRIMARY after object=%s exact rule unchanged\n' "$(exact_sha "$tag")"
[[ "$(rule_projection)" == "$original_rule" ]]
