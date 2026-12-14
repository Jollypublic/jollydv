//! Account names and the failure table.
//!
//! No OS call. [`parse`] splits the name typed at `/sign-in` into what `LogonUserW` is given, whether the account is
//! local, and the failure budget's key. [`outcome`] maps a `LogonUserW` failure code to the one answer every failure
//! gets.

/// A parsed account name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    /// The user name passed to `LogonUserW`: the part after `\`, or the whole UPN.
    pub user: String,
    /// The domain passed to `LogonUserW`: `.` for a local account, `None` (NULL) only for a UPN.
    pub domain: Option<String>,
    /// The account is in the local account database: a bare name, `.\user` or `HOST\user`.
    pub local: bool,
    /// The failure budget's key: the case-folded user part alone, for every name form.
    pub key: String,
}

/// Why a typed name is refused before Windows is called.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameError {
    /// The user part, or the domain or UPN suffix it names, is empty.
    Empty,
    /// The name holds a NUL.
    Nul,
    /// The name holds more than one `\`.
    Backslashes,
}

impl std::fmt::Display for NameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Empty => "an empty part in the account name",
            Self::Nul => "a NUL in the account name",
            Self::Backslashes => "more than one backslash in the account name",
        })
    }
}

impl std::error::Error for NameError {}

/// Splits `typed` into an [`Account`]; `computer` is the host's own name, which makes `HOST\user` local.
///
/// A bare `user`, `.\user` and `HOST\user` (`HOST` equal to `computer`, case-insensitively) are local and get the
/// domain `.`, which limits the check to the local account database; any other `X\user` keeps `X`; `user@suffix` is
/// a UPN and gets no domain (a NULL domain with a non-UPN name would select NTLM). Microsoft and Entra ID
/// forms get no special parsing.
pub fn parse(typed: &str, computer: &str) -> Result<Account, NameError> {
    if typed.contains('\0') {
        return Err(NameError::Nul);
    }
    let (user, domain, local) = match typed.split_once('\\') {
        Some((_, rest)) if rest.contains('\\') => return Err(NameError::Backslashes),
        Some((domain, user)) => {
            if domain.is_empty() {
                return Err(NameError::Empty);
            }
            let local = domain == "." || fold(domain) == fold(computer);
            let domain = if local { "." } else { domain };
            (user, Some(domain.to_owned()), local)
        }
        None if typed.contains('@') => (typed, None, false),
        None => (typed, Some(".".to_owned()), true),
    };
    Ok(Account {
        user: user.to_owned(),
        domain,
        local,
        key: fold(user_part(user)?),
    })
}

/// The user part of `user`, the name given to `LogonUserW`: all of it, or what comes before its first `@`, whether
/// or not a domain was typed too, so that `X\user@suffix` keys on `user` like every other form. An empty user
/// part or UPN suffix is refused.
fn user_part(user: &str) -> Result<&str, NameError> {
    match user.split_once('@') {
        Some((part, suffix)) if part.is_empty() || suffix.is_empty() => Err(NameError::Empty),
        Some((part, _)) => Ok(part),
        None if user.is_empty() => Err(NameError::Empty),
        None => Ok(user),
    }
}

/// Case folding for the budget's key: upper then lower case, so that two spellings Windows may match (`ſ` and `s`,
/// `K` and the Kelvin sign) share a key. Folding more than Windows does only merges budgets, which errs towards
/// refusing.
fn fold(s: &str) -> String {
    s.to_uppercase().to_lowercase()
}

/// What JDV answers for a failure of the check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The one `auth_failed` reply; `log` is the Windows code, for the host log only.
    AuthFailed { log: u32 },
}

/// The `LogonUserW` failure codes known by name. Each, like any code not listed, is [`Outcome::AuthFailed`].
pub const LISTED: [(u32, &str); 21] = [
    (1326, "ERROR_LOGON_FAILURE"),
    (1327, "ERROR_ACCOUNT_RESTRICTION"),
    (1328, "ERROR_INVALID_LOGON_HOURS"),
    (1329, "ERROR_INVALID_WORKSTATION"),
    (1330, "ERROR_PASSWORD_EXPIRED"),
    (1907, "ERROR_PASSWORD_MUST_CHANGE"),
    (1331, "ERROR_ACCOUNT_DISABLED"),
    (1793, "ERROR_ACCOUNT_EXPIRED"),
    (1909, "ERROR_ACCOUNT_LOCKED_OUT"),
    (1385, "ERROR_LOGON_TYPE_NOT_GRANTED"),
    (1380, "ERROR_LOGON_NOT_GRANTED"),
    (1935, "ERROR_AUTHENTICATION_FIREWALL_FAILED"),
    (1937, "ERROR_NTLM_BLOCKED"),
    (1311, "ERROR_NO_LOGON_SERVERS"),
    (1355, "ERROR_NO_SUCH_DOMAIN"),
    (1908, "ERROR_DOMAIN_CONTROLLER_NOT_FOUND"),
    (1398, "ERROR_TIME_SKEW"),
    (1792, "ERROR_NETLOGON_NOT_STARTED"),
    (1788, "ERROR_TRUSTED_DOMAIN_FAILURE"),
    (1789, "ERROR_TRUSTED_RELATIONSHIP_FAILURE"),
    (1790, "ERROR_TRUST_FAILURE"),
];

/// The outcome of a `LogonUserW` failure `code`: always [`Outcome::AuthFailed`], listed or not.
pub fn outcome(code: u32) -> Outcome {
    Outcome::AuthFailed { log: code }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "WIN-HOST";

    fn ok(typed: &str) -> Account {
        parse(typed, HOST).unwrap_or_else(|e| panic!("{typed:?} refused: {e}"))
    }

    #[test]
    fn a_bare_name_is_local_with_a_dot_domain() {
        let a = ok("alice");
        assert_eq!(a.user, "alice");
        assert_eq!(a.domain.as_deref(), Some("."));
        assert!(a.local);
        let dot = ok(r".\alice");
        assert_eq!(
            (dot.user.as_str(), dot.domain.as_deref(), dot.local),
            ("alice", Some("."), true)
        );
        let host = ok(r"win-host\alice");
        assert_eq!(
            (host.user.as_str(), host.domain.as_deref(), host.local),
            ("alice", Some("."), true)
        );
        let other = ok(r"CORP\alice");
        assert_eq!(
            (other.user.as_str(), other.domain.as_deref(), other.local),
            ("alice", Some("CORP"), false)
        );
    }

    #[test]
    fn every_form_of_one_user_has_one_key() {
        let forms = [
            "alice",
            r".\alice",
            r"WIN-HOST\alice",
            r"win-host.corp.example\alice",
            r"CORP\alice",
            "alice@corp.example",
        ];
        for form in forms {
            assert_eq!(ok(form).key, "alice", "{form}");
        }
    }

    /// `X\user@suffix` once keyed on `user@suffix`, a budget of its own (#1444): it keys on the user alone.
    #[test]
    fn a_domain_and_a_upn_suffix_still_key_on_the_user_alone() {
        for form in [
            r"CORP\alice@corp.example",
            r".\alice@x",
            r"WIN-HOST\Alice@corp.example",
        ] {
            assert_eq!(ok(form).key, "alice", "{form}");
        }
        // What Windows is given stays as typed.
        let a = ok(r"CORP\alice@corp.example");
        assert_eq!(
            (a.user.as_str(), a.domain.as_deref()),
            ("alice@corp.example", Some("CORP"))
        );
        // An empty user part or suffix is refused here as in a UPN, never an empty key.
        for form in [r"CORP\@corp.example", r"CORP\alice@"] {
            assert_eq!(parse(form, HOST), Err(NameError::Empty), "{form}");
        }
    }

    #[test]
    fn the_key_is_case_folded() {
        assert_eq!(ok("Alice").key, "alice");
        assert_eq!(ok(r"CORP\ALICE").key, "alice");
        assert_eq!(ok("ALICE@Corp.Example").key, "alice");
        // A name differing only in case keeps its spelling for Windows.
        assert_eq!(ok("Alice").user, "Alice");
    }

    #[test]
    fn a_upn_has_no_domain() {
        let a = ok("alice@corp.example");
        assert_eq!(a.user, "alice@corp.example");
        assert_eq!(a.domain, None);
        assert!(!a.local);
    }

    #[test]
    fn a_bare_name_never_gets_a_null_domain() {
        for form in ["alice", r".\alice", r"WIN-HOST\alice", r"CORP\alice"] {
            assert!(ok(form).domain.is_some(), "{form}");
        }
        for form in [r"\alice", r"alice\", "", "@corp.example", "alice@", r".\"] {
            assert_eq!(parse(form, HOST), Err(NameError::Empty), "{form:?}");
        }
        assert_eq!(parse("ali\0ce", HOST), Err(NameError::Nul));
    }

    #[test]
    fn two_backslashes_are_refused() {
        for form in [r"a\b\alice", r"\\alice", r"CORP\alice\"] {
            assert_eq!(parse(form, HOST), Err(NameError::Backslashes), "{form}");
        }
    }

    #[test]
    fn every_listed_code_is_auth_failed() {
        for (code, name) in LISTED {
            assert_eq!(outcome(code), Outcome::AuthFailed { log: code }, "{name}");
        }
        for code in [1326, 1385, 1330, 1907, 1311] {
            assert!(
                LISTED.iter().any(|&(c, _)| c == code),
                "the table names {code}"
            );
        }
    }

    #[test]
    fn an_unlisted_code_is_auth_failed_too() {
        for code in [0, 5, 87, 1300, 0xFFFF_FFFF] {
            assert_eq!(outcome(code), Outcome::AuthFailed { log: code });
        }
    }
}
