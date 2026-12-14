use if_addrs::{get_if_addrs, IfAddr, Interface};

/// The addresses on this machine a listener can be bound to.
///
/// Every address of every interface that is up, so the "Specific address" choice offers what the
/// host actually has rather than a guess: loopback, LAN addresses, docker and VPN interfaces, and
/// IPv6 including its scope.
pub struct LocalAddresses;

// Note: Java's private LocalAddresses() {} constructor has no Rust counterpart; the type has
// no state.
impl LocalAddresses {
    pub fn all() -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        // Note: java.net.NetworkInterface -> if-addrs (approved mapping). if-addrs yields one
        // Interface per address, so Java's interface loop and address loop flatten into one; the
        // duplicate check below makes the flattening equivalent. if-addrs 0.13 exposes no IFF_UP
        // flag, so Java's `ni.isUp()` filter cannot be reproduced: getifaddrs still omits entries
        // with no address, but an interface that is down yet keeps an address is not dropped here.
        if let Ok(interfaces) = get_if_addrs() {
            for ni in interfaces {
                let s = host_address(&ni);
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
        // Note: Java catches Exception around the whole walk; get_if_addrs reports one
        // io::Result for the walk, so a failure leaves no addresses instead of a partial list.
        // No interfaces readable: loopback is still bindable.
        if !out.iter().any(|a| a == "127.0.0.1") {
            out.insert(0, String::from("127.0.0.1"));
        }
        // Routable addresses first, then loopback, then link-local IPv6, which
        // is the order they are useful in.
        out.sort_by_key(|a| Self::rank(a));
        out
    }

    fn rank(a: &str) -> i32 {
        if a.starts_with("fe80:") {
            return 3;
        }
        if a.contains(':') {
            return 2;
        }
        if a.starts_with("127.") {
            return 1;
        }
        0
    }
}

// Note: InetAddress#getHostAddress has no std counterpart. IPv4 keeps Java's dotted quad.
// IPv6 is rendered the way Java's Inet6Address.numericToTextFormat renders it: eight lowercase hex
// groups with no "::" compression. Java also appends "%scope" to an address that has one, and on
// this platform those are the link-local addresses; if-addrs exposes the interface name but not the
// numeric sin6_scope_id, so the name is the only scope this crate can report.
fn host_address(ni: &Interface) -> String {
    match ni.addr {
        IfAddr::V4(ref a) => a.ip.to_string(),
        IfAddr::V6(ref a) => {
            let s = a.ip.segments();
            let mut text = format!(
                "{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}:{:x}",
                s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]
            );
            if a.ip.is_unicast_link_local() {
                text.push('%');
                text.push_str(&ni.name);
            }
            text
        }
    }
}
