//! Finds IPv4, IPv6 and MAC addresses in text and turns them into numbers, so that every way of
//! writing an address compares equal and a network is one contiguous range.
//!
//! The index and `has` both use `find`, which is what keeps them in agreement.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Addr {
    V4(u32),
    V6(u128),
    Mac(u64),
}

impl From<IpAddr> for Addr {
    /// An IPv4 address written as IPv6 (::ffff:10.0.0.1) is the IPv4 address.
    fn from(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(a) => Addr::V4(a.into()),
            IpAddr::V6(a) => Addr::V6(a.into()),
        }
    }
}

fn word(c: u8) -> bool {
    c.is_ascii_alphanumeric()
}

fn hex(b: &[u8]) -> Option<u64> {
    b.iter().try_fold(0, |n, c| Some(n << 4 | (*c as char).to_digit(16)? as u64))
}

fn text(b: &[u8]) -> &str {
    std::str::from_utf8(b).unwrap_or("")
}

/// Call `emit` for every address in `s`.
pub fn find(s: &str, mut emit: impl FnMut(Addr)) {
    let b = s.as_bytes();
    let clean = |a: usize, z: usize| (a == 0 || !word(b[a - 1])) && (z == b.len() || !word(b[z]));

    // runs of digits and dots, and Cisco-style MACs (0011.2233.4455), both of which need a dot
    let mut next = 0;
    let mut from = 0;
    while let Some(dot) = memchr::memchr(b'.', &b[from..]).map(|i| i + from) {
        from = dot + 1;
        if dot >= 4 && b.get(dot + 5) == Some(&b'.') && dot + 10 <= b.len() {
            let (a, z) = (dot - 4, dot + 10);
            let lone = (a == 0 || b[a - 1] != b'.') && (z == b.len() || b[z] != b'.' || b.get(z + 1).is_none_or(|c| !word(*c)));
            if let (true, true, Some(x), Some(y), Some(w)) = (lone, clean(a, z), hex(&b[a..dot]), hex(&b[dot + 1..dot + 5]), hex(&b[dot + 6..z])) {
                emit(Addr::Mac(x << 32 | y << 16 | w));
            }
        }
        if dot < next {
            continue; // already part of the last run
        }
        let digit = |c: &u8| c.is_ascii_digit() || *c == b'.';
        let mut a = dot - b[..dot].iter().rev().take_while(|c| digit(c)).count();
        let mut z = dot + b[dot..].iter().take_while(|c| digit(c)).count();
        next = z;
        while a < z && b[a] == b'.' {
            a += 1;
        }
        while a < z && b[z - 1] == b'.' {
            z -= 1;
        }
        if (7..=15).contains(&(z - a)) && clean(a, z) {
            if let Ok(ip) = text(&b[a..z]).parse::<Ipv4Addr>() {
                emit(Addr::V4(ip.into()));
            }
        }
    }

    // runs of hex digits, colons and dots: IPv6 and ordinary MACs
    let mut from = 0;
    while let Some(colon) = memchr::memchr(b':', &b[from..]).map(|i| i + from) {
        let part = |c: &u8| c.is_ascii_hexdigit() || matches!(*c, b':' | b'.');
        let a = colon - b[from..colon].iter().rev().take_while(|c| part(c)).count();
        let z = colon + b[colon..].iter().take_while(|c| part(c)).count();
        from = z;
        // cheap first look: most colons are in times and key:value pairs
        let run = &b[a..z];
        let colons = run.iter().filter(|c| **c == b':').count();
        if colons >= 5 || (colons >= 2 && memchr::memmem::find(run, b"::").is_some()) {
            colon_run(run, a > 0 && word(b[a - 1]), z < b.len() && word(b[z]), &mut emit);
        }
    }

    // 00-11-22-33-44-55
    let mut from = 0;
    while let Some(dash) = memchr::memchr(b'-', &b[from..]).map(|i| i + from) {
        from = dash + 1;
        if dash < 2 || b.get(dash + 3) != Some(&b'-') || dash + 15 > b.len() {
            continue;
        }
        let (a, z) = (dash - 2, dash + 15);
        let lone = (a == 0 || b[a - 1] != b'-') && b.get(z) != Some(&b'-');
        if lone && clean(a, z) {
            if let Some(m) = mac_groups(&b[a..z], b'-') {
                emit(Addr::Mac(m));
                from = z;
            }
        }
    }
}

/// Exactly six two-digit groups.
fn mac_groups(b: &[u8], sep: u8) -> Option<u64> {
    if b.len() != 17 {
        return None;
    }
    (0..6).try_fold(0, |n, i| {
        let g = &b[i * 3..i * 3 + 2];
        (i == 5 || b[i * 3 + 2] == sep).then_some(())?;
        Some(n << 8 | hex(g)?)
    })
}

fn colon_run(mut r: &[u8], glued_left: bool, glued_right: bool, emit: &mut impl FnMut(Addr)) {
    // "src:2001:db8::1" and "2001:db8::1:eth0": the piece touching other letters isn't ours
    if glued_left {
        r = &r[r.iter().position(|c| *c == b':').map_or(r.len(), |i| i + 1)..];
    }
    if glued_right {
        r = &r[..r.iter().rposition(|c| *c == b':').unwrap_or(0)];
    }
    while let [rest @ .., b'.'] = r {
        r = rest;
    }
    if r.ends_with(b":") && !r.ends_with(b"::") {
        r = &r[..r.len() - 1];
    }
    if r.starts_with(b":") && !r.starts_with(b"::") {
        r = &r[1..];
    }
    if let Some(m) = mac_groups(r, b':') {
        return emit(Addr::Mac(m));
    }
    // iptables logs both MACs and the protocol as one string of 14 groups
    if r.len() == 41 && r[17] == b':' && r[35] == b':' {
        if let (Some(x), Some(y)) = (mac_groups(&r[..17], b':'), mac_groups(&r[18..35], b':')) {
            emit(Addr::Mac(x));
            return emit(Addr::Mac(y));
        }
    }
    // the whole thing, or with a port (and interface) on the end
    for _ in 0..3 {
        if let Ok(ip) = text(r).parse::<Ipv6Addr>() {
            return emit(IpAddr::V6(ip).into());
        }
        let Some(cut) = r.iter().rposition(|c| *c == b':') else { return };
        r = &r[..cut];
    }
}

/// An address or network someone is looking for: everything from `lo` to `hi`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Target {
    pub lo: Addr,
    pub hi: Addr,
}

impl Target {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if let Some((bits, width, len)) = crate::engine::parse_cidr(s) {
            return Some(Self::net(bits, width, len));
        }
        // a MAC, in any style with separators
        let b = s.as_bytes();
        let m = match b.len() {
            17 => mac_groups(b, b':').or_else(|| mac_groups(b, b'-'))?,
            14 if b[4] == b'.' && b[9] == b'.' => hex(&b[..4])? << 32 | hex(&b[5..9])? << 16 | hex(&b[10..])?,
            _ => return None,
        };
        Some(Self { lo: Addr::Mac(m), hi: Addr::Mac(m) })
    }

    /// From `parse_cidr`'s (bits, width, prefix length).
    pub fn net(bits: u128, width: u8, len: u8) -> Self {
        let host = u128::MAX.checked_shr(128 - (width - len) as u32).unwrap_or(0);
        let make = |x: u128| if width == 32 { Addr::V4(x as u32) } else { Addr::V6(x) };
        Self { lo: make(bits & !host), hi: make(bits | host) }
    }

    pub fn holds(&self, a: Addr) -> bool {
        self.lo <= a && a <= self.hi && std::mem::discriminant(&a) == std::mem::discriminant(&self.lo)
    }

    pub fn is_mac(&self) -> bool {
        matches!(self.lo, Addr::Mac(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(s: &str) -> Vec<String> {
        let mut v = vec![];
        find(s, |a| {
            v.push(match a {
                Addr::V4(x) => Ipv4Addr::from(x).to_string(),
                Addr::V6(x) => Ipv6Addr::from(x).to_string(),
                Addr::Mac(m) => format!("mac {m:012x}"),
            })
        });
        v
    }

    #[test]
    fn finds_addresses() {
        for (s, want) in [
            ("src=10.1.2.3:443:X0 dst=192.168.1.20.", vec!["10.1.2.3", "192.168.1.20"]),
            ("x10.1.2.3 10.1.2.3x 1.2.3.4.5 5..1.2.3.4 1.2.3 256.1.1.1 01.2.3.4 1.2.3.45678", vec![]),
            ("10.1.2.3-10.1.2.9,(10.1.2.4)", vec!["10.1.2.3", "10.1.2.9", "10.1.2.4"]),
            ("2001:DB8::1 and 2001:0db8:0:0:0:0:0:1", vec!["2001:db8::1", "2001:db8::1"]),
            ("[2001:db8::1]:443 src:2001:db8::2 2001:db8::3:eth0 2001:db8::4. 2001:db8::5: ::1", vec![
                "2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4", "2001:db8::5", "::1",
            ]),
            ("2001:db8::1:51234:X0 fe80::1%eth0/64", vec!["2001:db8::1", "fe80::1"]),
            ("::ffff:0a09:0807", vec!["10.9.8.7"]),
            ("::ffff:10.9.8.7", vec!["10.9.8.7", "10.9.8.7"]),
            ("2026-12-20 12:00:05 a:b:c std::string 12:00:05.123456", vec![]),
            ("00:11:22:aa:BB:cc 00-11-22-AA-bb-cc 0011.22aa.bbcc.", vec!["mac 001122aabbcc"; 3]),
            ("MAC=02:00:5e:00:00:01:aa:bb:cc:dd:ee:ff:08:00 SRC", vec!["mac 02005e000001", "mac aabbccddeeff"]),
            ("01-00-11-22-33-44-55 a00-11-22-33-44-55 550e8400-e29b-41d4-a716-446655440000", vec![]),
            ("", vec![]), (":", vec![]), ("::", vec!["::"]), (":::::::::", vec![]), ("....", vec![]), ("-----------------", vec![]),
            ("\u{e9}10.1.2.3\u{e9} \u{e9}::1\u{e9}", vec!["10.1.2.3", "::1"]),
        ] {
            let (mut got, mut want): (Vec<String>, Vec<String>) = (all(s), want.into_iter().map(String::from).collect());
            got.sort();
            want.sort();
            assert_eq!(got, want, "{s}");
        }
    }

    #[test]
    fn targets() {
        let t = |s: &str| Target::parse(s).unwrap();
        assert_eq!(t("10.1.2.3/16"), Target { lo: Addr::V4(0x0a010000), hi: Addr::V4(0x0a01ffff) });
        assert_eq!(t("0.0.0.0/0"), Target { lo: Addr::V4(0), hi: Addr::V4(u32::MAX) });
        assert_eq!(t("::/0").hi, Addr::V6(u128::MAX));
        assert_eq!(t("2001:db8::1/128").lo, t("2001:DB8:0::1").hi);
        assert_eq!(t("00-11-22-33-44-55"), t("0011.2233.4455"));
        assert!(t("::/0").holds(Addr::V6(5)) && !t("::/0").holds(Addr::Mac(5)) && !t("::/0").holds(Addr::V4(5)));
        for s in ["", "10.1.2", "001122334455", "10.1.2.3/33", "00:11:22:33:44", "00:11-22:33:44:55", "bob", "10.1.2.3:443"] {
            assert_eq!(Target::parse(s), None, "{s}");
        }
    }

    #[test]
    fn hostile_text_never_panics() {
        let bits = ["1", "ff", ":", "::", ".", "-", "10.1.2.3", "00", "a", "g", "\u{e9}", "0011", " ", "%", "["];
        let mut x = 12345u64;
        for _ in 0..200_000 {
            let mut s = String::new();
            for _ in 0..12 {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                s += bits[(x >> 40) as usize % bits.len()];
            }
            find(&s, |_| {});
            Target::parse(&s);
        }
    }
}
