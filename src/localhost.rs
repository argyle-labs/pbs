//! Whether a URL host names the machine this plugin runs on.

use std::net::IpAddr;

/// Host part of `scheme://host[:port]/...`, brackets stripped from IPv6.
pub fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let auth = rest.split(['/', '?', '#']).next()?;
    let auth = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    let host = if let Some(v6) = auth.strip_prefix('[') {
        v6.split(']').next()?
    } else {
        auth.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// `host` is loopback, this host's name (short or qualified), or one of its
/// interface addresses.
pub fn is_this_host(host: &str) -> bool {
    matches_local(host, &hostname(), &interface_addrs())
}

pub(crate) fn matches_local(host: &str, hostname: &str, addrs: &[IpAddr]) -> bool {
    if host == "localhost" {
        return true;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ip.is_loopback() || addrs.contains(&ip);
    }
    let short = |h: &str| h.split('.').next().unwrap_or("").to_ascii_lowercase();
    !hostname.is_empty() && short(host) == short(hostname)
}

fn hostname() -> String {
    let mut buf = [0u8; 256];
    // SAFETY: buf is valid for its length; gethostname NUL-terminates on success.
    if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } != 0 {
        return String::new();
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn interface_addrs() -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs allocates a list freed below with freeifaddrs; each
    // ifa_addr is read only after checking its family.
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return out;
        }
        let mut cur = head;
        while !cur.is_null() {
            let a = (*cur).ifa_addr;
            if !a.is_null() {
                match (*a).sa_family as libc::c_int {
                    libc::AF_INET => {
                        let sin = &*(a as *const libc::sockaddr_in);
                        out.push(IpAddr::from(
                            u32::from_be(sin.sin_addr.s_addr).to_be_bytes(),
                        ));
                    }
                    libc::AF_INET6 => {
                        let sin6 = &*(a as *const libc::sockaddr_in6);
                        out.push(IpAddr::from(sin6.sin6_addr.s6_addr));
                    }
                    _ => {}
                }
            }
            cur = (*cur).ifa_next;
        }
        libc::freeifaddrs(head);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_host_parses_common_shapes() {
        assert_eq!(
            url_host("https://pbs.lan:8007/api2").as_deref(),
            Some("pbs.lan")
        );
        assert_eq!(url_host("https://[::1]:8007").as_deref(), Some("::1"));
        assert_eq!(
            url_host("https://u:p@10.0.0.5:8007").as_deref(),
            Some("10.0.0.5")
        );
        assert_eq!(url_host("https://").as_deref(), None);
    }

    #[test]
    fn local_means_loopback_own_name_or_own_address() {
        let addrs = ["10.0.0.5".parse().unwrap()];
        assert!(matches_local("127.0.0.1", "maple", &addrs));
        assert!(matches_local("::1", "maple", &addrs));
        assert!(matches_local("localhost", "maple", &addrs));
        assert!(matches_local("maple.lan", "maple", &addrs));
        assert!(matches_local("10.0.0.5", "maple", &addrs));
        assert!(!matches_local("10.0.0.6", "maple", &addrs));
        assert!(!matches_local("willow", "maple", &addrs));
        assert!(!matches_local("willow", "", &addrs));
    }

    #[test]
    fn interface_addrs_include_loopback() {
        assert!(interface_addrs().iter().any(IpAddr::is_loopback));
    }
}
