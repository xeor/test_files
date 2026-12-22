# TODO

- **MD5 chosen-prefix collision** (`crypto/collision/md5_cpc_{a,b}.sh`): generator and container are ready, the run is not done (10-20 h on 6 CPUs).
  - Run: `nohup _script/container.sh crypto/collision sh _script/cpc_build.sh > ~/cpc.log 2>&1 &`
  - Then: README line under `collision/`, `python3 _script/content.py`.
  - Why: different, freely chosen prefixes with the same MD5 (rogue CA, Flame); the fastcoll pair shares its prefix.
