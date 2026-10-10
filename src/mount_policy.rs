//! NFS mount policy for datastore backing stores.
//!
//! - `soft` returns EIO once `timeo`/`retrans` run out, failing a backup mid-write;
//!   datastores must be `hard` (the NFS default when neither is given).
//! - The NFS server this targets hangs on v4; the version is pinned (default 3).
//! - fstab entries need `x-systemd.automount` and `nofail` so a server reboot
//!   neither loses the mount nor blocks host boot.

use plugin_toolkit::prelude::*;

#[orca_struct]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub source: String,
    pub target: String,
    pub fstype: String,
    pub options: Vec<String>,
}

/// Which table an entry came from; durability options exist only in fstab.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Table {
    Fstab,
    Live,
}

/// fstab and /proc/mounts share a format; octal escapes (`\040`) are decoded.
pub fn parse_table(text: &str) -> Vec<MountEntry> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let source = unescape(f.next()?);
            let target = unescape(f.next()?);
            let fstype = f.next()?.to_string();
            let options = f
                .next()
                .unwrap_or("defaults")
                .split(',')
                .map(str::to_string)
                .collect();
            Some(MountEntry {
                source,
                target,
                fstype,
                options,
            })
        })
        .collect()
}

fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let octal = (b[i] == b'\\')
            .then(|| s.get(i + 1..i + 4))
            .flatten()
            .and_then(|oct| u8::from_str_radix(oct, 8).ok());
        if let Some(v) = octal {
            out.push(v);
            i += 4;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn components(p: &str) -> Vec<&str> {
    p.split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect()
}

/// The entry whose mount point is the longest component-prefix of `path`. In a
/// live table the last mount at that point wins, matching kernel stacking.
pub fn backing<'a>(path: &str, entries: &'a [MountEntry]) -> Option<&'a MountEntry> {
    let p = components(path);
    entries
        .iter()
        .filter(|e| p.starts_with(&components(&e.target)))
        .max_by_key(|e| components(&e.target).len())
        .and_then(|best| {
            let depth = components(&best.target).len();
            entries.iter().rev().find(|e| {
                components(&e.target).len() == depth && p.starts_with(&components(&e.target))
            })
        })
}

fn opt<'a>(e: &'a MountEntry, key: &str) -> Option<&'a str> {
    e.options.iter().find_map(|o| match o.split_once('=') {
        Some((k, v)) if k == key => Some(v),
        None if o == key => Some(""),
        _ => None,
    })
}

pub const DEFAULT_NFS_VERSION: &str = "3";

/// `3`, `3.0` and `3.0.0` name the same version.
fn same_version(a: &str, b: &str) -> bool {
    let norm = |v: &str| {
        let mut parts: Vec<&str> = v.trim().split('.').collect();
        while parts.len() > 1 && parts.last() == Some(&"0") {
            parts.pop();
        }
        parts.join(".")
    };
    norm(a) == norm(b)
}

fn is_nfs(e: &MountEntry) -> bool {
    matches!(e.fstype.as_str(), "nfs" | "nfs4")
}

/// Option keys whose values are credentials.
const SECRET_OPTIONS: &[&str] = &["password", "pass", "credentials", "username", "user"];

/// The entry with credential option values replaced.
fn redacted(e: &MountEntry) -> MountEntry {
    let options = e
        .options
        .iter()
        .map(|o| match o.split_once('=') {
            Some((k, _)) if SECRET_OPTIONS.contains(&k.to_ascii_lowercase().as_str()) => {
                format!("{k}=<redacted>")
            }
            _ => o.clone(),
        })
        .collect();
    MountEntry {
        options,
        ..e.clone()
    }
}

/// Policy problems for one entry; empty for non-NFS or compliant entries.
pub fn problems(e: &MountEntry, table: Table, version: &str) -> Vec<String> {
    if !is_nfs(e) {
        return Vec::new();
    }
    let mut out = Vec::new();
    if opt(e, "soft").is_some() || opt(e, "softerr").is_some() {
        out.push(format!(
            "{} is soft-mounted: I/O errors abort backups mid-write; use hard",
            e.target
        ));
    }
    let vers = opt(e, "vers").or_else(|| opt(e, "nfsvers"));
    let v4 = version == "4" || version.starts_with("4.");
    match (e.fstype.as_str(), vers) {
        ("nfs4", None) if v4 => {}
        ("nfs4", None) => out.push(format!("{} is NFSv4; pin vers={version}", e.target)),
        (_, Some(v)) if same_version(v, version) => {}
        (_, Some(v)) => out.push(format!(
            "{} uses NFS vers={v}; pin vers={version}",
            e.target
        )),
        (_, None) => out.push(format!(
            "{} does not pin an NFS version and may negotiate another; pin vers={version}",
            e.target
        )),
    }
    if table == Table::Fstab {
        for need in ["x-systemd.automount", "nofail"] {
            if opt(e, need).is_none() {
                out.push(format!(
                    "{} fstab entry lacks {need}; the mount is not durable across server reboots",
                    e.target
                ));
            }
        }
    }
    out
}

#[orca_struct]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountCheck {
    pub path: String,
    /// Live NFS mount backing `path`, credentials redacted. Absent for non-NFS
    /// backing (including an autofs trigger not yet mounted).
    pub live: Option<MountEntry>,
    /// fstab NFS entry for the same mount point, credentials redacted.
    pub fstab: Option<MountEntry>,
    pub ok: bool,
    pub problems: Vec<String>,
}

pub fn check(path: &str, live: &[MountEntry], fstab: &[MountEntry], version: &str) -> MountCheck {
    let live_e = backing(path, live).filter(|e| is_nfs(e));
    let fstab_e = backing(path, fstab).filter(|e| is_nfs(e));
    let mut out: Vec<String> = Vec::new();
    let mut push = |p: String| {
        if !out.contains(&p) {
            out.push(p);
        }
    };
    if let Some(e) = live_e {
        problems(e, Table::Live, version)
            .into_iter()
            .for_each(&mut push);
    }
    if let Some(e) = fstab_e {
        problems(e, Table::Fstab, version)
            .into_iter()
            .for_each(&mut push);
    }
    if live_e.is_some() && fstab_e.is_none() {
        push(format!(
            "{path} is on an NFS mount with no fstab entry; it will not return after a reboot"
        ));
    }
    MountCheck {
        path: path.to_string(),
        ok: out.is_empty(),
        problems: out,
        live: live_e.map(redacted),
        fstab: fstab_e.map(redacted),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD_FSTAB: &str = "\
# comment
UUID=abc / ext4 defaults 0 1
nas:/mnt/user/pbs /mnt/pbs nfs vers=3,hard,x-systemd.automount,nofail,_netdev 0 0
";

    #[test]
    fn compliant_datastore_mount_passes() {
        let live = parse_table("nas:/mnt/user/pbs /mnt/pbs nfs rw,vers=3,hard,proto=tcp 0 0\n");
        let c = check("/mnt/pbs", &live, &parse_table(GOOD_FSTAB), "3");
        assert!(c.ok, "{:?}", c.problems);
    }

    #[test]
    fn soft_mount_is_rejected() {
        let live = parse_table("nas:/pbs /mnt/pbs nfs rw,vers=3,soft,timeo=50 0 0\n");
        let c = check("/mnt/pbs", &live, &parse_table(GOOD_FSTAB), "3");
        assert_eq!(c.problems.len(), 1);
        assert!(c.problems[0].contains("soft-mounted"));
    }

    #[test]
    fn version_must_be_pinned_to_3() {
        let e = |s: &str| parse_table(s).remove(0);
        assert!(problems(&e("n:/p /m nfs4 rw,hard 0 0"), Table::Live, "3")[0].contains("NFSv4"));
        assert!(
            problems(&e("n:/p /m nfs rw,nfsvers=4.2 0 0"), Table::Live, "3")[0]
                .contains("vers=4.2")
        );
        assert!(
            problems(&e("n:/p /m nfs rw,hard 0 0"), Table::Live, "3")[0].contains("does not pin")
        );
        assert!(problems(&e("n:/p /m nfs rw,nfsvers=3 0 0"), Table::Live, "3").is_empty());
        assert!(problems(&e("/dev/sdb1 /m ext4 rw,soft 0 0"), Table::Live, "3").is_empty());
    }

    #[test]
    fn fstab_entry_needs_automount_and_nofail() {
        let fstab = parse_table("nas:/pbs /mnt/pbs nfs vers=3,hard 0 0\n");
        let c = check("/mnt/pbs/store", &[], &fstab, "3");
        assert_eq!(c.problems.len(), 2, "{:?}", c.problems);
    }

    #[test]
    fn live_nfs_without_fstab_is_flagged() {
        let live = parse_table("nas:/pbs /mnt/pbs nfs rw,vers=3,hard 0 0\n");
        let c = check("/mnt/pbs", &live, &[], "3");
        assert!(c.problems[0].contains("no fstab entry"));
    }

    #[test]
    fn backing_is_longest_component_prefix_and_last_stacked() {
        let live = parse_table(
            "/dev/sda1 / ext4 rw 0 0\nnas:/a /mnt/pbs nfs rw,vers=4 0 0\nnas:/b /mnt/pbs nfs rw,vers=3 0 0\nnas:/c /mnt/pbs2 nfs rw 0 0\n",
        );
        assert_eq!(backing("/mnt/pbs/x", &live).unwrap().source, "nas:/b");
        assert_eq!(backing("/mnt/pbs2", &live).unwrap().source, "nas:/c");
        assert_eq!(backing("/srv", &live).unwrap().target, "/");
    }

    #[test]
    fn octal_escapes_are_decoded() {
        let e = parse_table("nas:/my\\040share /mnt/my\\040pbs nfs vers=3 0 0\n").remove(0);
        assert_eq!(e.target, "/mnt/my pbs");
    }

    #[test]
    fn version_is_a_parameter_and_3_0_equals_3() {
        let e = |s: &str| parse_table(s).remove(0);
        assert!(problems(&e("n:/p /m nfs rw,vers=3.0 0 0"), Table::Live, "3").is_empty());
        assert!(problems(&e("n:/p /m nfs rw,vers=4.1 0 0"), Table::Live, "4.1").is_empty());
        assert!(!problems(&e("n:/p /m nfs rw,vers=3 0 0"), Table::Live, "4.1").is_empty());
        assert!(problems(&e("n:/p /m nfs4 rw,vers=4.2 0 0"), Table::Live, "4.2").is_empty());
    }

    #[test]
    fn non_nfs_entries_are_not_echoed_and_credentials_are_redacted() {
        let fstab =
            parse_table("//nas/pbs /mnt/pbs cifs username=svc,password=hunter2,vers=3.0 0 0\n");
        let c = check("/mnt/pbs", &[], &fstab, "3");
        assert!(c.fstab.is_none() && c.live.is_none());
        let live = parse_table("nas:/pbs /mnt/pbs nfs rw,vers=3,hard,user=svc,pass=x 0 0\n");
        let c = check("/mnt/pbs", &live, &parse_table(GOOD_FSTAB), "3");
        let opts = c.live.unwrap().options.join(",");
        assert!(
            opts.contains("user=<redacted>") && opts.contains("pass=<redacted>"),
            "{opts}"
        );
        assert!(!opts.contains("svc"));
    }

    #[test]
    fn problems_are_fully_deduplicated() {
        // The same soft-mount message arises from both tables.
        let live = parse_table("nas:/pbs /mnt/pbs nfs rw,vers=3,soft 0 0\n");
        let fstab =
            parse_table("nas:/pbs /mnt/pbs nfs vers=3,soft,x-systemd.automount,nofail 0 0\n");
        let c = check("/mnt/pbs", &live, &fstab, "3");
        assert_eq!(c.problems.len(), 1, "{:?}", c.problems);
    }

    #[test]
    fn autofs_trigger_before_first_use_passes() {
        let live = parse_table(
            "/dev/sda1 / ext4 rw 0 0\nsystemd-1 /mnt/pbs autofs rw,fd=45,pgrp=1,timeout=0,direct 0 0\n",
        );
        let c = check("/mnt/pbs", &live, &parse_table(GOOD_FSTAB), "3");
        assert!(c.ok, "{:?}", c.problems);
        assert!(c.live.is_none());
        assert!(c.fstab.is_some());
    }
}
