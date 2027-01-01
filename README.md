<p align="center">
  <img src="assets/icon-256.png" width="120" alt="pbs" />
</p>

# pbs

Proxmox Backup Server is a dedicated backup solution for VMs, containers, and hosts.

A first-party [orca](https://github.com/argyle-labs/orca) plugin (appliance integration).

This plugin connects orca to a pbs install, and **can deploy one**: it declares the `docker` / `podman` runtimes and ships the container image this repo builds (`docker/Dockerfile`). Point orca at an existing pbs, or let `service.deploy` stand one up.

---

## Run it without orca

Install pbs per the upstream project: <https://www.proxmox.com/en/proxmox-backup-server>. It listens on port `8007` by default; this plugin talks to that endpoint (host, credentials/token).

### Container image

Proxmox ships PBS for bare metal and VMs only — there is **no official container image**. This repo builds one from Debian 13 plus Proxmox's own `pbs-no-subscription` repo, so the packages are first-party and no third-party image enters the supply chain.

```
ghcr.io/argyle-labs/pbs:4.2
```

Run it directly:

```sh
docker run -d --name pbs -p 8007:8007 \
  --tmpfs /run/proxmox-backup:rw,nosuid,nodev,mode=0755 \
  -v pbs-config:/etc/proxmox-backup \
  -v pbs-lib:/var/lib/proxmox-backup \
  -v pbs-logs:/var/log/proxmox-backup \
  -v /srv/backups:/mnt/datastore/primary \
  ghcr.io/argyle-labs/pbs:4.2
```

`/etc/proxmox-backup` **must** persist: it holds `authkey.key` and `proxy.pem`, which are the server's identity. Keep them and existing PVE clients stay trusted across a container recreate; lose them and every client has to re-verify a new fingerprint.

PBS normally runs as two systemd units (`proxmox-backup` as root, `proxmox-backup-proxy` as `backup`, ordered after it). The image's entrypoint reproduces that ordering and privilege split under `tini`, and exits if either daemon dies so the container restarts as a whole rather than serving with half of PBS up.

### Running on a NAS (Unraid, Synology, TrueNAS)

PBS runs its proxy as `backup`, uid/gid **34** on a stock install. On a NAS whose shares are owned by a fixed account — Unraid uses `nobody:users` = **99:100** — every file PBS writes lands as a bare numeric `34`, outside the host's permission model, and tools that reason about share ownership stop working.

Set `PUID`/`PGID` to the host's expected ids:

```sh
docker run -d --name pbs -p 8007:8007 \
  -e PUID=99 -e PGID=100 \
  --tmpfs /run/proxmox-backup:rw,nosuid,nodev,mode=0755 \
  -v pbs-config:/etc/proxmox-backup \
  -v /mnt/user/pbs:/mnt/datastore/primary \
  ghcr.io/argyle-labs/pbs:4.2
```

The entrypoint remaps the `backup` account at start and re-stamps anything the old identity owned in `/etc/proxmox-backup`. It defaults to `34`/`34`, i.e. unchanged from a stock install.

Note this only governs **new** writes. An existing datastore written under a different uid keeps that ownership until you `chown` it.

The `--tmpfs /run/proxmox-backup` is **required**, not optional: PBS keeps its config-version cache in shared memory there and needs that path on tmpfs. Without it the server still starts and serves, but traffic control silently fails to load (`path "/run/proxmox-backup/shmem" is not on tmpfs`). The entrypoint warns when it is missing.

When orca deploys the workload it mounts this tmpfs at 16m, but it cannot yet set `mode` or `nosuid,nodev`: orca's deploy `Mount` has no field for tmpfs options. Until it does, the mount uses the runtime's defaults.

Datastore contents are mounted in from outside and are never part of the image or the config volume.

**The config backup is secret-grade.** orca's self-config backup of this plugin's workload covers `/etc/proxmox-backup` and `/var/lib/proxmox-backup`, which include `token.shadow` (API token secret hashes), `authkey.key` (the ticket signing key), `tfa.json` and the tape encryption keys. Anyone who can read that backup can mint PBS tickets, so store it only on a destination you would trust with the server itself.


See [proxmox-backup-restore.md](docs/proxmox-backup-restore.md) for worked operator notes.

## With orca

`service.*` deploys and backs up pbs itself. A running server is reached through core's `instances` resource: an instance config of `tokenId` (`user@realm!tokenid`), `routes`, and either a certificate `fingerprint` pin or `insecure`, with the token secret as the `token_secret` secret reference. The plugin implements core seams:

- `task`: PBS tasks and their logs across every enabled instance; task ids are `<instance>/UPID:…`, and cancel stops a running task.
- `schedule`: sync jobs, verify jobs and each datastore's GC schedule as `<instance>/<sync|verify|gc>/<id>`. Cron is translated to PBS calendar events (`M H * * *`, `M H * * D`, `@daily`-style); disabling clears the schedule. New verify and GC schedules take a datastore `target` (`<instance>/<store>` to pick an instance); a sync job needs a remote and is created on the server first. Run returns the started task.
- `diagnostics`: datastore health (reachability, mount and maintenance state, free space under 10%, last GC, verify-job coverage) as findings per `<instance>/<datastore>`.
- `account`: a backup client host as account `<datastore>/<host>`: namespace `hosts/<host>`, user `<host>@pbs`, token `<host>@pbs!backup`, and `DatastoreBackup` + `DatastorePowerUser` on `/datastore/<ds>/hosts/<host>` only. Create reports drift and fixes it; pass role `adopt` to take over a `<host>@pbs` user orca did not create. The minted secret is stored as orca secret `pbs.<instance>.host_<host>_token` and never returned. Delete revokes ACLs, token and user and keeps the backups.

The remaining `pbs.*` tools have no core seam yet:

- `pbs.datastore.list|detail` — datastores, usage, group/snapshot counts, GC state.
- `pbs.namespace.list|create|delete`
- `pbs.snapshot.list` — per-snapshot verify state.
- `pbs.group.list|delete` — across one or more datastores; delete refuses if a confirmed group changed since the dry run.
- `pbs.prune` — keeps the last 10 per group unless other `keep_*` options are given; needs `backup_type` or `all_groups`.

Mutating tools plan on `dryRun` and apply otherwise; `namespace.delete`, `group.delete` and `prune` apply only the `items` (change targets) echoed from the dry run, and a confirmed delete whose contents changed is refused.

### Backing up the server's own config

The plugin registers a `pbs-config` backup kind with orca's backup domain. `backup.run --kind pbs-config` copies `/etc/proxmox-backup` of every PBS container on the host, read from its config volume (`<volume root>/<instance>-config/_data`; the volume root defaults to `/var/lib/docker/volumes`, override with `ORCA_PBS_VOLUME_ROOT`). That covers `datastore.cfg`, `user.cfg`, `acl.cfg`, `token.shadow`, the sync, verify and prune job configs, `remote.cfg` and the server identity. Lock files, `.bak-*` rotations and symlinks are skipped, and datastore contents are never included. Each backup is a file tree plus a manifest recording every directory's and file's permission bits and owner, and every file's size and SHA-256.

The volume is writable by the container, so every path in it is opened from a directory handle one component at a time, never following a symlink. Device nodes and FIFOs are never opened. The whole config is read into memory while the backup holds PBS's own config lock files shared (PBS takes them with `flock`, so its writers wait out the reads), every source file is checked again, and the locks are released before anything is written. If anything changed during the read, it is retried once and otherwise refused. Each file is hashed from the bytes read off the source, and the written copy is checked against those hashes. Reads are capped at 16 MiB per file and 256 MiB in total. A backup is refused if `user.cfg`, `acl.cfg`, `authkey.*` or `proxy.*` is missing; API tokens without a secret in `token.shadow` are named in the backup's note.

This is the server's config only. The `service.*` workload backup of the same container (above) also archives `/var/lib/proxmox-backup`; this kind is the one to schedule and restore a server from.

**Targets for this kind must be root-only.** The backup holds token hashes and the ticket signing key. Every payload file is set to `0600` and every directory to `0700`; on a target that ignores modes (CIFS) the backup's note says so, and the share's own permissions are all that protects it. Every restore, live or scratch, first checks the backup record's checksum against the payload's manifest and refuses a backup whose checksum is missing or wrong. **That checksum detects corruption, not tampering:** it is stored in the backup store beside the backup it covers, so anyone who can write to the store can replace both. Until [orca#478](https://gitea.scottkey.me/argyle-labs/orca/issues/478) holds the checksum in orca's database or keys it, keep the store writable by root only. Restore output says the same in its `integrity` field.

- Retention is keep-last 10; orca prunes by the retention of the target that receives the backup, so set `keep_last: 10` on that target.
- `pbs.config_restore` restores a backup into a scratch directory and verifies the copy: every checksum, the datastores in `datastore.cfg`, and the API tokens in `user.cfg`. `payload` must be a `pbs-config` payload directory inside a backup store (the `path` from `backup.list`); that check catches pointing at the wrong directory and is not a security boundary. `dest` must not exist; it is created `0700`. The dry run verifies the backup in place, lists the files it would write, and reports anything that would block execute.
- `backup.restore --kind pbs-config` restores onto the live config volume: **stop the container, restore, start it.** The restore refuses while any container mounts the volume by name or by path, and treats container state it cannot read or parse as running; it checks again after replacing the files. It verifies the backup first and writes nothing if verification fails. It checks each file against the manifest as it stages it, fsyncs them all, sets the originals aside, then replaces them, and on any reported error puts the originals back and removes directories it created. It never writes through a symlink. Files and the directories it creates get the owner recorded in the backup; a directory that already exists keeps its owner and only takes the recorded mode. It then checks every restored file's contents, owner and mode, and every directory's mode. Files the backup does not hold are left in place.
- `pbs.config_recover --instance <i> --action rollback|finish` settles a restore that was cut off (a crash or power loss mid-restore leaves `.orca-restore-*`, `.orca-prev-*` and an `.orca-swap-*` marker at the config root, and the next restore refuses until they are settled). The marker records how far the restore got. `rollback` puts the originals back and removes directories the restore created; `finish` completes the restore and is refused unless the restore had reached the swap, so a restore that was still staging or already rolling back can only be rolled back. The marker lives in the container-writable volume, so recovery treats it as a pointer only. `finish` reads the manifest again from the backup slot the marker names. It refuses unless that slot is in a backup store outside docker's data root (the parent of the volume root, whose volumes and image layers are all writable by containers), still verifies, is a backup of this instance and matches the marker byte for byte. The dry run shows that slot, and `finish` must be given it as `--payload <slot path>`. If retention prunes the slot while a restore is interrupted, `finish` can no longer verify it and only `rollback` remains. It writes each staged file's checked bytes to a new file and renames that into place, re-applies directory modes (it never changes a directory's owner), then checks the result as a restore does and reports it. `rollback` only acts on files carrying the marker's tag. A file the marker says the restore added is left in place and named in the plan, and a set-aside original that is a symlink is refused. Instance names must match `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`, and walks stop at 32 directory levels. If a swap fails and the rollback cannot be recorded in the marker, the restore puts nothing back and leaves both actions open. Leftovers with no marker are removed. A directory named like a leftover is never removed automatically; recovery says so and leaves it to you. Plans on `dryRun`; needs the container stopped.

## Layout

- `src/` — the plugin (pure Rust): the `ServiceBackend` descriptor and the `pbs.*` API verbs.
- `tests/fixtures/` — PBS API responses the unit tests decode.
- `docs/` — standalone operator notes.
- [CAPABILITIES.md](CAPABILITIES.md) — the service-backend contract checklist.
- `assets/` — plugin icon.
