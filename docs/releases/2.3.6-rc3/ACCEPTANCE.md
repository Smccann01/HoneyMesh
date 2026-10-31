# 2.3.6-rc3 AMD64 acceptance record

Date: 31 October 2026. Scope: Debian/RPM package lifecycle in disposable systemd containers; no live host or public ingress changed.

| Check | Ubuntu 24.04 Debian | Fedora 43 RPM |
| --- | --- | --- |
| Clean install and systemd start | Pass | Pass |
| Local HTTPS health with generated CA | TEST, Community, 0 bans, sharing off | TEST, Community, 0 bans, sharing off |
| Remove package | Service stopped, no HoneyMesh process | Service stopped, no HoneyMesh process |
| Runtime state after removal | Retained | Retained |
| rc2→rc3 upgrade | Config, runtime state, and node/CA cert hashes preserved; service healthy | Not run |
| XDP packet test | Not run | Not run |

The earlier rc2 removal test reproduced the defect: `dpkg -r honeymesh` removed the binary and unit while `systemctl` still reported an active HoneyMesh process. The process was stopped manually in the disposable container. The first rc3 RPM build exposed premature expansion of the `%preun` argument; its removal still left the service active. That RPM was discarded and rebuilt after the template correction. The final RPM removal test passed.

`go test ./...` passed. `python3 tools/verify-release-packs.py dist/rc3-amd64 --amd64-only` passed for all three AMD64 formats. SHA-256:

```text
4d0054126bb5faa394f8baaae6743e5f47a2638b48a48e473bd56e48b0f0702b  honeymesh_2.3.6-rc3-Iron-Hive_amd64.deb
397a9c39d3af9893f50f8e4a02b8fd8044e70d6e016c159dc6b187428ee8f290  honeymesh-2.3.6-1.rc3_Iron_Hive.x86_64.rpm
fc62be0a7c10422c92eadffd357485bae5c04a7239fbbcf80f187eb1ee58c23b  honeymesh-2.3.6-rc3-Iron-Hive-linux-amd64.tar.gz
```

This verifies service startup and lifecycle only. A supported fresh VPS/VM install, tarball install, RPM upgrade, and packet-level enforcement/rollback remain separate release gates.
