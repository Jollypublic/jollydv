//! The trusted source ranges of `--trusted-source`: whether a peer's address is in one of them.
//!
//! A range is CIDR text or a bare address (a range of one address), IPv4 or IPv6; host bits past
//! the prefix are cleared. An IPv4-mapped IPv6 address is looked up as the IPv4 address it maps,
//! so it matches an IPv4 range. The set keys nothing: the connection and sign-in limits key a
//! source as before, and take [`Trusted::contains`]'s answer from their caller as a flag.

use std::net::IpAddr;

/// One range: its address with the host bits cleared, and its prefix length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Range {
    V4(u32, u32),
    V6(u128, u32),
}

impl Range {
    /// `text` as a range; the error names it.
    fn parse(text: &str) -> Result<Range, String> {
        let (addr, prefix) = match text.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (text, None),
        };
        let ip: IpAddr = addr
            .parse()
            .map_err(|_| format!("{text:?} is not an address or a range in CIDR form"))?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) => (!p.is_empty() && p.len() <= 3 && p.bytes().all(|b| b.is_ascii_digit()))
                .then(|| p.parse().ok())
                .flatten()
                .filter(|&p| p <= max)
                .ok_or_else(|| format!("{text:?}: the prefix must be a number from 0 to {max}"))?,
        };
        Ok(match ip {
            IpAddr::V4(a) => Range::V4(u32::from(a) & mask(prefix, 32) as u32, prefix),
            IpAddr::V6(a) => {
                let net = u128::from(a) & mask(prefix, 128);
                // Written in IPv4-mapped form, a range of /96 or longer is an IPv4 range: the
                // same addresses, and `contains` unmaps the peer before looking it up.
                if prefix >= 96 && net >> 32 == 0xffff {
                    Range::V4(net as u32, prefix - 96)
                } else {
                    Range::V6(net, prefix)
                }
            }
        })
    }

    /// Wider than a /8 (IPv4) or a /32 (IPv6): every address in it skips the per-source limits, so
    /// the start-up log names it.
    fn is_wide(self) -> bool {
        match self {
            Range::V4(_, p) => p < 8,
            Range::V6(_, p) => p < 32,
        }
    }

    fn contains(self, ip: IpAddr) -> bool {
        match (self, ip.to_canonical()) {
            (Range::V4(net, p), IpAddr::V4(a)) => u32::from(a) & mask(p, 32) as u32 == net,
            (Range::V6(net, p), IpAddr::V6(a)) => u128::from(a) & mask(p, 128) == net,
            _ => false,
        }
    }
}

/// The low `bits` bits of a mask whose top `prefix` bits are set, `prefix <= bits <= 128`.
fn mask(prefix: u32, bits: u32) -> u128 {
    let ones = u128::MAX >> (128 - bits);
    ones & !(ones.checked_shr(prefix).unwrap_or(0))
}

/// The trusted ranges, each beside the text the operator gave; the default set is empty and
/// contains nothing. Two sets are equal when they hold the same ranges, however they were written.
#[derive(Clone, Debug, Default)]
pub struct Trusted(Vec<(Range, String)>);

impl PartialEq for Trusted {
    fn eq(&self, other: &Self) -> bool {
        self.0
            .iter()
            .map(|(r, _)| r)
            .eq(other.0.iter().map(|(r, _)| r))
    }
}

impl Eq for Trusted {}

impl Trusted {
    /// The set of `texts`, each a range in CIDR form or a bare address. The first that is
    /// neither, or whose prefix is longer than its family allows, is the error, naming it.
    pub fn parse<S: AsRef<str>>(texts: impl IntoIterator<Item = S>) -> Result<Self, String> {
        let ranges = texts.into_iter().map(|t| {
            let t = t.as_ref();
            Range::parse(t).map(|r| (r, t.to_owned()))
        });
        ranges.collect::<Result<_, _>>().map(Trusted)
    }

    /// Whether `ip`, unmapped first if it is an IPv4-mapped IPv6 address, is in a range.
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|(r, _)| r.contains(ip))
    }

    /// The ranges wider than a /8 (IPv4) or a /32 (IPv6), as given; one written in IPv4-mapped
    /// form is judged as the IPv4 range it is.
    pub fn wide(&self) -> impl Iterator<Item = &str> {
        self.0
            .iter()
            .filter(|(r, _)| r.is_wide())
            .map(|(_, t)| t.as_str())
    }

    /// How many ranges the set holds.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the set holds no range: no flag was given, and no address is trusted.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    // Documentation-range addresses, built from numbers.
    fn v4(c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(192, 0, c, d)
    }
    fn v6(h: u16, l: u16) -> Ipv6Addr {
        Ipv6Addr::new(0x2001, 0xdb8, 0, h, 0, 0, 0, l)
    }
    fn set(texts: &[String]) -> Trusted {
        Trusted::parse(texts).unwrap_or_else(|e| panic!("{texts:?}: {e}"))
    }
    fn has(t: &Trusted, ip: impl Into<IpAddr>) -> bool {
        t.contains(ip.into())
    }

    #[test]
    fn an_ipv4_range_holds_its_first_and_last_address_and_nothing_either_side() {
        let t = set(&[format!("{}/24", v4(2, 0))]);
        assert!(has(&t, v4(2, 0)));
        assert!(has(&t, v4(2, 255)));
        assert!(!has(&t, v4(1, 255)));
        assert!(!has(&t, v4(3, 0)));
        assert_eq!(t.len(), 1);
    }

    #[test]
    fn host_bits_past_the_prefix_are_cleared() {
        let t = set(&[format!("{}/30", v4(2, 7))]);
        assert_eq!(t, set(&[format!("{}/30", v4(2, 4))]));
        assert!(has(&t, v4(2, 4)));
        assert!(has(&t, v4(2, 7)));
        assert!(!has(&t, v4(2, 3)));
        assert!(!has(&t, v4(2, 8)));
    }

    #[test]
    fn a_zero_prefix_holds_its_whole_family() {
        let t = set(&[format!("{}/0", v4(2, 1))]);
        assert!(has(&t, Ipv4Addr::from(0u32)));
        assert!(has(&t, Ipv4Addr::from(u32::MAX)));
        assert!(!has(&t, v6(1, 1)));
        let t = set(&[format!("{}/0", v6(1, 1))]);
        assert!(has(&t, Ipv6Addr::from(0u128)));
        assert!(has(&t, Ipv6Addr::from(u128::MAX)));
        assert!(!has(&t, v4(2, 1)));
    }

    #[test]
    fn a_bare_address_is_a_range_of_one() {
        let t = set(&[v4(2, 9).to_string(), v6(1, 9).to_string()]);
        assert_eq!(t.len(), 2);
        assert!(has(&t, v4(2, 9)));
        assert!(!has(&t, v4(2, 8)));
        assert!(!has(&t, v4(2, 10)));
        assert!(has(&t, v6(1, 9)));
        assert!(!has(&t, v6(1, 8)));
        assert!(!has(&t, v6(1, 10)));
        assert_eq!(
            t,
            set(&[format!("{}/32", v4(2, 9)), format!("{}/128", v6(1, 9))])
        );
    }

    #[test]
    fn a_mapped_address_matches_an_ipv4_range() {
        let t = set(&[format!("{}/24", v4(2, 0))]);
        assert!(has(&t, v4(2, 77).to_ipv6_mapped()));
        assert!(!has(&t, v4(3, 77).to_ipv6_mapped()));
    }

    #[test]
    fn a_range_written_in_mapped_form_is_the_ipv4_range() {
        let one = set(&[v4(2, 9).to_ipv6_mapped().to_string()]);
        assert_eq!(one, set(&[v4(2, 9).to_string()]));
        let net = set(&[format!("{}/120", v4(2, 0).to_ipv6_mapped())]);
        assert_eq!(net, set(&[format!("{}/24", v4(2, 0))]));
        for t in [&one, &net] {
            assert!(has(t, v4(2, 9)));
            assert!(has(t, v4(2, 9).to_ipv6_mapped()));
            assert!(!has(t, v4(3, 9)));
        }
        // Under /96 it stays an IPv6 range, and an IPv4 peer never matches it.
        let wide = set(&[format!("{}/95", v4(2, 0).to_ipv6_mapped())]);
        assert!(!has(&wide, v4(2, 9)));
        assert!(!has(&wide, v4(2, 9).to_ipv6_mapped()));
    }

    #[test]
    fn the_peer_is_unmapped_then_looked_up() {
        // An IPv4-compatible address isn't mapped: it is IPv6, outside an IPv4 range.
        let t = set(&[format!("{}/24", v4(2, 0))]);
        assert!(!has(&t, v4(2, 9).to_ipv6_compatible()));
        // A mapped peer is IPv4, outside an IPv6 range that holds its mapped form.
        let t = set(&[format!("{}/64", Ipv6Addr::UNSPECIFIED)]);
        assert!(has(&t, Ipv6Addr::new(0, 0, 0, 0, 1, 0, 0, 1)));
        assert!(!has(&t, v4(2, 9).to_ipv6_mapped()));
    }

    #[test]
    fn an_ipv6_range_holds_its_first_and_last_address_and_nothing_either_side() {
        let t = set(&[format!("{}/64", v6(5, 0))]);
        let first = u128::from(v6(5, 0));
        let last = first | u128::from(u64::MAX);
        assert!(has(&t, Ipv6Addr::from(first)));
        assert!(has(&t, Ipv6Addr::from(last)));
        assert!(!has(&t, Ipv6Addr::from(first - 1)));
        assert!(!has(&t, Ipv6Addr::from(last + 1)));
        // Families never cross.
        assert!(!has(&t, v4(2, 0)));
    }

    #[test]
    fn the_empty_set_holds_nothing() {
        let t = Trusted::default();
        assert!(t.is_empty());
        assert_eq!(t, set(&[]));
        assert!(!has(&t, v4(2, 1)));
        assert!(!has(&t, v6(1, 1)));
        assert!(!has(&t, Ipv4Addr::LOCALHOST));
    }

    /// The ranges wider than a /8 (IPv4) or a /32 (IPv6), as the operator wrote them.
    fn wide(texts: &[String]) -> Vec<String> {
        set(texts).wide().map(str::to_owned).collect()
    }

    #[test]
    fn an_ipv4_range_wider_than_a_slash_8_is_wide() {
        let seven = format!("{}/7", Ipv4Addr::new(192, 0, 0, 0));
        let eight = format!("{}/8", Ipv4Addr::new(192, 0, 0, 0));
        let zero = format!("{}/0", v4(2, 0));
        assert_eq!(wide(&[seven.clone(), eight, zero.clone()]), [seven, zero]);
    }

    #[test]
    fn an_ipv6_range_wider_than_a_slash_32_is_wide() {
        let at = |p: u32| format!("{}/{p}", v6(0, 0));
        assert_eq!(wide(&[at(31), at(32), at(0)]), [at(31), at(0)]);
    }

    #[test]
    fn a_range_in_mapped_form_is_judged_as_ipv4() {
        // In mapped form, a /103 is the IPv4 /7 and a /104 the /8.
        let mapped = |p: u32| format!("{}/{p}", Ipv4Addr::new(192, 0, 0, 0).to_ipv6_mapped());
        assert_eq!(wide(&[mapped(103), mapped(104)]), [mapped(103)]);
    }

    #[test]
    fn narrow_ranges_and_the_empty_set_are_not_wide() {
        let narrow = [
            format!("{}/24", v4(2, 0)),
            v4(2, 1).to_string(),
            format!("{}/48", v6(0, 0)),
        ];
        assert!(wide(&narrow).is_empty());
        assert_eq!(Trusted::default().wide().count(), 0);
    }

    #[test]
    fn each_bad_text_is_an_error_naming_it() {
        let bad = [
            format!("{}/33", v4(2, 0)),
            format!("{}/129", v6(1, 0)),
            format!("{}/", v4(2, 0)),
            format!("{}/+8", v4(2, 0)),
            format!("{}/-1", v4(2, 0)),
            format!("{}/x", v6(1, 0)),
            format!("{}/24/8", v4(2, 0)),
            format!("{}/24", v4(2, 0)).replace(".0/", ".256/"),
            "classroom".to_owned(),
            "/24".to_owned(),
            String::new(),
        ];
        for text in bad {
            let ok = [v4(2, 1).to_string(), text.clone()];
            let e = Trusted::parse(&ok).err();
            let e = e.unwrap_or_else(|| panic!("{text:?} accepted"));
            assert!(e.contains(&format!("{text:?}")), "{text:?}: {e}");
        }
    }
}
