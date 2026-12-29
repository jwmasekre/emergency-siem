//! `like_any(text, '["%a%", "b_c"]')`: does text match any of many LIKE patterns, ignoring case?
//!
//! Detection rules come with thousands of patterns. One pass with an Aho-Corasick automaton
//! finds which could match, instead of one pass over the text for each.

use aho_corasick::{AhoCorasick, AhoCorasickKind};
use anyhow::{Result, anyhow, bail};
use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};

#[derive(Debug, Clone, Copy, PartialEq)]
enum Tok {
    /// Lower case.
    Char(char),
    One,
    Any,
}

struct Pattern {
    toks: Vec<Tok>,
    /// `%text%` in plain ASCII: finding the text is all there is to it.
    contains: bool,
}

pub struct LikeAny {
    patterns: Vec<Pattern>,
    find: Option<AhoCorasick>,
    /// Which pattern each literal in `find` belongs to.
    owner: Vec<usize>,
    /// Patterns without a literal to look for.
    rest: Vec<usize>,
    all_contain: bool,
}

fn low(c: char) -> char {
    if c.is_ascii() { c.to_ascii_lowercase() } else { c.to_lowercase().next().unwrap_or(c) }
}

fn parse(pattern: &str) -> Result<Vec<Tok>> {
    let mut out = Vec::new();
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        out.push(match c {
            '%' if out.last() == Some(&Tok::Any) => continue,
            '%' => Tok::Any,
            '_' => Tok::One,
            '\\' => match chars.next() {
                Some(c @ ('%' | '_' | '\\')) => Tok::Char(c),
                _ => bail!("like_any: \\ must be followed by %, _ or \\"),
            },
            c => Tok::Char(low(c)),
        });
    }
    Ok(out)
}

/// The longest run of plain ASCII text.
fn literal(toks: &[Tok]) -> String {
    let mut best = String::new();
    let mut now = String::new();
    for t in toks.iter().chain([&Tok::Any]) {
        match t {
            Tok::Char(c) if c.is_ascii() => now.push(*c),
            _ => {
                if now.len() > best.len() {
                    best = std::mem::take(&mut now);
                }
                now.clear();
            }
        }
    }
    best
}

/// How much text a pattern pins down: the length of its longest literal.
pub fn strength(pattern: &str) -> usize {
    parse(pattern).map_or(0, |t| literal(&t).len())
}

fn matches(toks: &[Tok], text: &str) -> bool {
    let (mut p, mut rest) = (0, text.chars());
    // where to resume if the text after the latest % turns out not to fit
    let mut retry: Option<(usize, std::str::Chars)> = None;
    loop {
        if toks.get(p) == Some(&Tok::Any) {
            p += 1;
            if p == toks.len() {
                return true;
            }
            retry = Some((p, rest.clone()));
            continue;
        }
        let ok = match (toks.get(p), rest.next()) {
            (None, None) => return true,
            (Some(_), None) => return false,
            (Some(Tok::One), Some(_)) => true,
            (Some(Tok::Char(want)), Some(c)) => low(c) == *want,
            _ => false,
        };
        if ok {
            p += 1;
        } else {
            let Some((at, from)) = &mut retry else { return false };
            from.next();
            p = *at;
            rest = from.clone();
        }
    }
}

impl LikeAny {
    fn new(patterns: &[String]) -> Result<Self> {
        let (mut literals, mut owner, mut rest) = (vec![], vec![], vec![]);
        let mut out = Vec::with_capacity(patterns.len());
        for (i, p) in patterns.iter().enumerate() {
            let toks = parse(p)?;
            let l = literal(&toks);
            let contains = toks.len() == l.len() + 2 && toks[0] == Tok::Any && toks[toks.len() - 1] == Tok::Any;
            if l.is_empty() {
                rest.push(i);
            } else {
                literals.push(l);
                owner.push(i);
            }
            out.push(Pattern { toks, contains });
        }
        let find = match literals.len() {
            0 => None,
            _ => {
                // a DFA is several times quicker, but takes memory for every byte of every pattern
                let small = literals.iter().map(String::len).sum::<usize>() < 60_000;
                let kind = small.then_some(AhoCorasickKind::DFA);
                Some(AhoCorasick::builder().ascii_case_insensitive(true).kind(kind).build(&literals)?)
            }
        };
        let all_contain = rest.is_empty() && out.iter().all(|p| p.contains);
        Ok(Self { patterns: out, find, owner, rest, all_contain })
    }

    /// From the JSON list in a query. Queries ask again for every batch of rows, so keep them.
    pub fn get(json: &str) -> Result<Arc<Self>> {
        static CACHE: OnceLock<RwLock<HashMap<String, Arc<LikeAny>, ahash::RandomState>>> = OnceLock::new();
        let cache = CACHE.get_or_init(Default::default);
        if let Some(l) = cache.read().unwrap().get(json) {
            return Ok(l.clone());
        }
        let l = Arc::new(Self::new(&patterns(json)?)?);
        let mut c = cache.write().unwrap();
        if c.len() >= 20_000 {
            c.clear();
        }
        c.insert(json.to_string(), l.clone());
        Ok(l)
    }

    pub fn is_match(&self, text: &str) -> bool {
        if self.rest.iter().any(|i| matches(&self.patterns[*i].toks, text)) {
            return true;
        }
        let Some(find) = self.find.as_ref().filter(|f| f.is_match(text)) else { return false };
        if self.all_contain {
            return true;
        }
        // a pattern either fits the whole text or doesn't, so try each only once
        let mut tried: Vec<usize> = Vec::new();
        find.find_overlapping_iter(text).any(|m| {
            let i = self.owner[m.pattern().as_usize()];
            let p = &self.patterns[i];
            if p.contains {
                return true;
            }
            if tried.contains(&i) {
                return false;
            }
            tried.push(i);
            matches(&p.toks, text)
        })
    }
}

pub fn patterns(json: &str) -> Result<Vec<String>> {
    serde_json::from_str(json).map_err(|_| anyhow!("like_any: the patterns must be a JSON list of strings"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn like() {
        for (pats, text, want) in [
            (&["%b%"][..], "aBc", true),
            (&["b%"], "abc", false),
            (&["A%"], "abc", true),
            (&["%BC"], "abc", true),
            (&["%ab"], "ab ab", true),
            (&["%ab"], "ab abc", false),
            (&["abc"], "ABC", true),
            (&["abc"], "abcd", false),
            (&["a_c"], "a\u{e9}c", true),
            (&["a_c"], "ac", false),
            (&["a%b%c"], "a-b-b-c", true),
            (&["a%b_c"], "a-bb-bxc", true),
            (&["a%b_c"], "a-bb-bxd", false),
            (&["%\\%%"], "100% sure", true),
            (&["%\\%%"], "100 sure", false),
            (&["%\\\\cmd.exe"], "C:\\x\\CMD.EXE", true),
            (&["%\\\\cmd.exe"], "C:\\x\\notcmd.exe", false),
            (&["\u{c9}t\u{e9}"], "\u{e9}T\u{c9}", true),
            (&["%\u{e9}%"], "x\u{c9}x", true),
            (&["%"], "", true),
            (&["_"], "", false),
            (&[""], "", true),
            (&[""], "x", false),
            (&["x%", "%y", "%mid%z"], "a mid z", true),
            (&["%she%", "he"], "he", true),
            (&["%abcd", "bc%", "%bc_"], "abcx", true),
        ] {
            let pats: Vec<String> = pats.iter().map(|s| s.to_string()).collect();
            assert_eq!(LikeAny::new(&pats).unwrap().is_match(text), want, "{pats:?} {text}");
        }
        assert!(LikeAny::new(&["a\\".into()]).is_err());
        assert_eq!(strength("%ab%cde_f"), 3);
    }

    #[test]
    fn hostile_text_stays_quick() {
        let l = LikeAny::new(&["a%a%a%a%b".into(), "%aaaaaaaa_c%".into()]).unwrap();
        let t = std::time::Instant::now();
        assert!(!l.is_match(&"a".repeat(100_000)));
        assert!(t.elapsed().as_secs() < 5);
    }
}
