#!/usr/bin/env bash
# Only the disposable replica set owned by this exact CI workflow.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${COMPOSE_PROJECT_NAME:-}" =~ ^grs-ci-[0-9]+-[0-9]+$ ]]
[[ "$(docker compose -f compose.integration.yml port mongo 27029)" == "127.0.0.1:27029" ]]
src="grs_test_$(openssl rand -hex 12)"
dst="grs_test_$(openssl rand -hex 12)"
marker="$(openssl rand -hex 16)"
[[ "$src" != "$dst" ]]
docker compose -f compose.integration.yml exec -T mongo bash -s -- "$src" "$dst" "$marker" <<'INNER'
set -euo pipefail
src="$1"; dst="$2"; marker="$3"
[[ "$src" =~ ^grs_test_[a-f0-9]{24}$ && "$dst" =~ ^grs_test_[a-f0-9]{24}$ && "$src" != "$dst" && "$marker" =~ ^[a-f0-9]{32}$ ]]
archive="$(mktemp /tmp/grs-ci-backup.XXXXXXXX)"
cleanup() {
  mongosh --host localhost --port 27029 --quiet --eval "
    const hello=db.hello();if(hello.setName!=='grsrs'||hello.isWritablePrimary!==true)quit(1);
    for(const name of ['$src','$dst']){const d=db.getSiblingDB(name);if(d.grs_test_owner.findOne({marker:'$marker'}))d.dropDatabase();}
  " >/dev/null 2>&1 || true
  rm -f -- "$archive"
}
trap cleanup EXIT
mongosh --host localhost --port 27029 --quiet --eval "
  const hello=db.hello();if(hello.setName!=='grsrs'||hello.isWritablePrimary!==true)quit(1);
  const names=db.adminCommand({listDatabases:1,nameOnly:true}).databases.map(x=>x.name);
  if(names.includes('$src')||names.includes('$dst'))quit(1);
  const d=db.getSiblingDB('$src');d.grs_test_owner.insertOne({marker:'$marker'});
  d.backup_cases.createIndex({caseRef:1},{unique:true});
  d.backup_cases.insertMany([{caseRef:'FICTIONAL-001',status:'resolved'},{caseRef:'FICTIONAL-002',status:'submitted'}]);
" >/dev/null
mongodump --host localhost --port 27029 --db "$src" --archive="$archive" --gzip >/dev/null 2>&1
test -s "$archive"
mongorestore --host localhost --port 27029 --archive="$archive" --gzip --nsInclude="$src.*" --nsFrom="$src.*" --nsTo="$dst.*" >/dev/null 2>&1
mongosh --host localhost --port 27029 --quiet --eval "
  const hello=db.hello();if(hello.setName!=='grsrs'||hello.isWritablePrimary!==true)quit(1);
  const before=db.getSiblingDB('$src'),after=db.getSiblingDB('$dst');
  if(!before.grs_test_owner.findOne({marker:'$marker'})||!after.grs_test_owner.findOne({marker:'$marker'}))quit(1);
  const project={_id:0,caseRef:1,status:1};
  const a=before.backup_cases.find({},project).sort({caseRef:1}).toArray();
  const b=after.backup_cases.find({},project).sort({caseRef:1}).toArray();
  if(a.length!==2||JSON.stringify(a)!==JSON.stringify(b))quit(1);
  if(!after.backup_cases.getIndexes().some(x=>x.unique===true&&JSON.stringify(x.key)===JSON.stringify({caseRef:1})))quit(1);
  print('Synthetic backup/restore records and unique index verified');
"
INNER
