#!/usr/bin/env python3
"""Generate seccomp/worker.json from Docker's default profile (seccomp/docker-default.json).

The only change: allow the two syscalls the worker needs to create and enter a per-job
user+network namespace without CAP_SYS_ADMIN, and only with these exact flags:

    unshare(CLONE_NEWUSER | CLONE_NEWNET)
    setns(fd, CLONE_NEWUSER)
    setns(fd, CLONE_NEWNET)

Everything else (mount, clone3, bpf, ptrace, ...) stays as restricted as Docker's default.
Source of docker-default.json: https://github.com/moby/profiles/blob/main/seccomp/default.json
"""
import json
from pathlib import Path

CLONE_NEWUSER = 0x10000000
CLONE_NEWNET = 0x40000000

here = Path(__file__).parent
profile = json.loads((here / "docker-default.json").read_text())
profile["syscalls"].append(
    {"names": ["unshare"], "action": "SCMP_ACT_ALLOW", "args": [{"index": 0, "value": CLONE_NEWUSER | CLONE_NEWNET, "op": "SCMP_CMP_EQ"}]}
)
for flag in (CLONE_NEWUSER, CLONE_NEWNET):
    profile["syscalls"].append({"names": ["setns"], "action": "SCMP_ACT_ALLOW", "args": [{"index": 1, "value": flag, "op": "SCMP_CMP_EQ"}]})
(here / "worker.json").write_text(json.dumps(profile, indent=2) + "\n")
print("wrote", here / "worker.json")
