use std::net::{IpAddr, SocketAddr};

/// The client's address, for the limits per IP and the list of sessions. `peer` is the address
/// the connection comes from; `forwarded` every value of `X-Forwarded-For`, in order.
///
/// The header counts only when `peer` is one of `trusted_proxies`
/// ([`crate::AuthConfig::trusted_proxies`]): each proxy adds, at the end, the address it saw, so
/// the client is the last one that is not a trusted proxy. What is before it, the client wrote.
///
/// Without a `peer` nothing can be trusted, and every client is `"unknown"`, sharing one limit.
pub fn client_ip<'a>(
    trusted_proxies: &[String],
    peer: Option<IpAddr>,
    forwarded: impl IntoIterator<Item = &'a str>,
) -> String {
    let Some(peer) = peer else {
        return "unknown".into();
    };
    let networks: Vec<_> = trusted_proxies
        .iter()
        .filter_map(|entry| parse_network(entry))
        .collect();
    let trusted = |ip: IpAddr| networks.iter().any(|network| contains(*network, ip));
    let mut client = peer.to_canonical();
    if trusted(client) {
        let hops: Vec<&str> = forwarded.into_iter().flat_map(|v| v.split(',')).collect();
        for hop in hops.into_iter().rev() {
            let Some(ip) = parse_hop(hop.trim()) else {
                break;
            };
            client = ip;
            if !trusted(ip) {
                break;
            }
        }
    }
    client.to_string()
}

/// An address in `X-Forwarded-For`; some proxies add the port.
fn parse_hop(hop: &str) -> Option<IpAddr> {
    hop.parse::<IpAddr>()
        .or_else(|_| hop.parse::<SocketAddr>().map(|addr| addr.ip()))
        .ok()
        .map(|ip| ip.to_canonical())
}

/// `10.0.0.0/8`, or a single address.
pub(crate) fn parse_network(entry: &str) -> Option<(IpAddr, u8)> {
    let (ip, bits) = match entry.split_once('/') {
        Some((ip, bits)) => (ip, Some(bits)),
        None => (entry, None),
    };
    let ip: IpAddr = ip.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let bits = match bits {
        Some(bits) => bits.parse().ok().filter(|bits| *bits <= max)?,
        None => max,
    };
    Some((ip, bits))
}

fn contains((network, bits): (IpAddr, u8), ip: IpAddr) -> bool {
    match (network, ip) {
        (IpAddr::V4(network), IpAddr::V4(ip)) => {
            let shift = 32 - u32::from(bits);
            (network.to_bits() ^ ip.to_bits())
                .checked_shr(shift)
                .unwrap_or(0)
                == 0
        }
        (IpAddr::V6(network), IpAddr::V6(ip)) => {
            let shift = 128 - u32::from(bits);
            (network.to_bits() ^ ip.to_bits())
                .checked_shr(shift)
                .unwrap_or(0)
                == 0
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_trusted_proxies_name_the_client() {
        let trusted = ["127.0.0.0/8", "::1", "10.1.0.0/16"].map(String::from);
        for (peer, forwarded, want) in [
            // Straight from the Internet: the header is the client's own.
            ("203.0.113.9", &["1.1.1.1"][..], "203.0.113.9"),
            ("10.2.0.1", &["1.1.1.1"], "10.2.0.1"),
            // Through a proxy, whatever the client wrote before.
            ("127.0.0.1", &["1.1.1.1, 203.0.113.9"], "203.0.113.9"),
            ("::1", &["2001:db8::7"], "2001:db8::7"),
            ("::ffff:127.0.0.1", &["203.0.113.9"], "203.0.113.9"),
            // Through two, and as a header of its own.
            (
                "127.0.0.1",
                &["1.1.1.1, 203.0.113.9, 10.1.2.3"],
                "203.0.113.9",
            ),
            ("127.0.0.1", &["1.1.1.1", "203.0.113.9"], "203.0.113.9"),
            // With a port.
            ("127.0.0.1", &["203.0.113.9:4711"], "203.0.113.9"),
            ("127.0.0.1", &["[2001:db8::7]:4711"], "2001:db8::7"),
            // Nothing usable from the proxy: the proxy itself, never the rest.
            ("127.0.0.1", &[], "127.0.0.1"),
            ("127.0.0.1", &["1.1.1.1, unknown"], "127.0.0.1"),
        ] {
            let got = client_ip(
                &trusted,
                Some(peer.parse().unwrap()),
                forwarded.iter().copied(),
            );
            assert_eq!(got, want, "{peer} {forwarded:?}");
        }
        assert_eq!(client_ip(&trusted, None, ["1.1.1.1"]), "unknown");
        let local = Some("127.0.0.1".parse().unwrap());
        assert_eq!(client_ip(&[], local, ["1.1.1.1"]), "127.0.0.1");
    }

    #[test]
    fn networks() {
        for bad in [
            "",
            "proxy",
            "10.0.0.0/33",
            "::/129",
            "10.0.0.0/",
            "10.0.0.0/-1",
        ] {
            assert_eq!(parse_network(bad), None, "{bad}");
        }
        let all = parse_network("0.0.0.0/0").unwrap();
        assert!(contains(all, "203.0.113.9".parse().unwrap()));
        assert!(!contains(all, "::1".parse().unwrap()));
    }
}
