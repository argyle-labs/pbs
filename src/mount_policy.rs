//! NFS mount policy for datastore backing stores.
//!
//! - `soft` returns EIO once `timeo`/`retrans` run out, failing a backup mid-write;
//!   datastores must be `hard` (the NFS default when neither is given).
//! - The NFS server this targets hangs on v4; the version is pinned to 3.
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

/// Policy problems for one entry; empty for non-NFS or compliant entries.
pub fn problems(e: &MountEntry, table: Table) -> Vec<String> {
    if !matches!(e.fstype.as_str(), "nfs" | "nfs4") {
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
    match (e.fstype.as_str(), vers) {
        ("nfs4", _) => out.push(format!("{} is NFSv4; pin vers=3", e.target)),
        (_, Some("3")) => {}
        (_, Some(v)) => out.push(format!("{} uses NFS vers={v}; pin vers=3", e.target)),
        (_, None) => out.push(format!(
            "{} does not pin an NFS version and may negotiate v4; pin vers=3",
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
    /// Live mount backing `path`, if any.
    pub live: Option<MountEntry>,
    /// fstab entry for the same mount point, if any.
    pub fstab: Option<MountEntry>,
    pub ok: bool,
    pub problems: Vec<String>,
}

pub fn check(path: &str, live: &[MountEntry], fstab: &[MountEntry]) -> MountCheck {
    let live_e = backing(path, live).cloned();
    let fstab_e = backing(path, fstab).cloned();
    let nfs = |e: &Option<MountEntry>| {
        e.as_ref()
            .is_some_and(|e| matches!(e.fstype.as_str(), "nfs" | "nfs4"))
    };
    let mut out = Vec::new();
    if let Some(e) = &live_e {
        out.extend(problems(e, Table::Live));
    }
    if let Some(e) = &fstab_e {
        out.extend(problems(e, Table::Fstab));
    }
    if nfs(&live_e) && !nfs(&fstab_e) {
        out.push(format!(
            "{path} is on an NFS mount with no fstab entry; it will not return after a reboot"
        ));
    }
    out.dedup();
    MountCheck {
        path: path.to_string(),
        ok: out.is_empty(),
        problems: out,
        live: live_e,
        fstab: fstab_e,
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
        let c = check("/mnt/pbs", &live, &parse_table(GOOD_FSTAB));
        assert!(c.ok, "{:?}", c.problems);
    }

    #[test]
    fn soft_mount_is_rejected() {
        let live = parse_table("nas:/pbs /mnt/pbs nfs rw,vers=3,soft,timeo=50 0 0\n");
        let c = check("/mnt/pbs", &live, &parse_table(GOOD_FSTAB));
        assert_eq!(c.problems.len(), 1);
        assert!(c.problems[0].contains("soft-mounted"));
    }

    #[test]
    fn version_must_be_pinned_to_3() {
        let e = |s: &str| parse_table(s).remove(0);
        assert!(problems(&e("n:/p /m nfs4 rw,hard 0 0"), Table::Live)[0].contains("NFSv4"));
        assert!(
            problems(&e("n:/p /m nfs rw,nfsvers=4.2 0 0"), Table::Live)[0].contains("vers=4.2")
        );
        assert!(problems(&e("n:/p /m nfs rw,hard 0 0"), Table::Live)[0].contains("does not pin"));
        assert!(problems(&e("n:/p /m nfs rw,nfsvers=3 0 0"), Table::Live).is_empty());
        assert!(problems(&e("/dev/sdb1 /m ext4 rw,soft 0 0"), Table::Live).is_empty());
    }

    #[test]
    fn fstab_entry_needs_automount_and_nofail() {
        let fstab = parse_table("nas:/pbs /mnt/pbs nfs vers=3,hard 0 0\n");
        let c = check("/mnt/pbs/store", &[], &fstab);
        assert_eq!(c.problems.len(), 2, "{:?}", c.problems);
    }

    #[test]
    fn live_nfs_without_fstab_is_flagged() {
        let live = parse_table("nas:/pbs /mnt/pbs nfs rw,vers=3,hard 0 0\n");
        let c = check("/mnt/pbs", &live, &[]);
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
}
