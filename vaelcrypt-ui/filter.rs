//! Local metadata search. Queries never become filesystem paths or shell patterns.

use std::{cell::RefCell, rc::Rc};

#[derive(Clone, Copy)]
enum Token {
    Literal(char),
    One,
    Many,
}

pub(crate) const HELP: &str = "Text finds a substring (team finds north-team). * matches any number of characters and ? matches one across the whole field (team*, report-?.age). Use \\*, \\? or \\\\ for literal characters. Brackets are literal. ASCII case is ignored except in fingerprints.";

/// Compiled substring or whole-field glob, without regex or locale rules.
pub(crate) struct Pattern(Query);

enum Query {
    Text(String),
    Glob(Vec<Token>),
}

impl Pattern {
    /// Compile at most 256 Unicode characters, rejecting ambiguous escapes.
    pub(crate) fn parse(query: &str) -> Result<Self, &'static str> {
        if query.chars().take(257).count() > 256 {
            return Err("Use at most 256 characters.");
        }
        let mut chars = if query.trim().is_empty() { "" } else { query }.chars();
        let mut tokens = Vec::new();
        let mut wildcard = false;
        while let Some(ch) = chars.next() {
            let token = match ch {
                '\\' => match chars.next() {
                    Some(literal @ ('*' | '?' | '\\')) => Token::Literal(literal),
                    _ => return Err("After \\ use *, ? or \\. Use \\\\ for a literal backslash."),
                },
                '*' => {
                    wildcard = true;
                    if matches!(tokens.last(), Some(Token::Many)) {
                        continue;
                    }
                    Token::Many
                }
                '?' => {
                    wildcard = true;
                    Token::One
                }
                literal => Token::Literal(literal),
            };
            tokens.push(token);
        }
        Ok(Self(if wildcard {
            Query::Glob(tokens)
        } else {
            Query::Text(
                tokens
                    .into_iter()
                    .filter_map(|token| match token {
                        Token::Literal(ch) => Some(ch),
                        _ => None,
                    })
                    .collect(),
            )
        }))
    }

    /// Match a single field using ASCII folding only when requested.
    pub(crate) fn matches(&self, field: &str, fold_ascii: bool) -> bool {
        match &self.0 {
            Query::Text(needle) if needle.is_empty() => true,
            Query::Text(needle) if fold_ascii => field
                .as_bytes()
                .windows(needle.len())
                .any(|part| part.eq_ignore_ascii_case(needle.as_bytes())),
            Query::Text(needle) => field.contains(needle),
            Query::Glob(tokens) => {
                let mut input = field.chars();
                let mut index = 0;
                let mut retry = None;
                while let Some(ch) = input.clone().next() {
                    match tokens.get(index) {
                        Some(Token::Literal(value))
                            if *value == ch || (fold_ascii && value.eq_ignore_ascii_case(&ch)) =>
                        {
                            index += 1;
                            input.next();
                        }
                        Some(Token::One) => {
                            index += 1;
                            input.next();
                        }
                        Some(Token::Many) => {
                            index += 1;
                            retry = Some((index, input.clone()));
                        }
                        _ => {
                            let Some((after_star, tail)) = &mut retry else {
                                return false;
                            };
                            if tail.next().is_none() {
                                return false;
                            }
                            index = *after_star;
                            input = tail.clone();
                        }
                    }
                }
                tokens[index..]
                    .iter()
                    .all(|token| matches!(token, Token::Many))
            }
        }
    }
}

/// Cache match indices across list commits; invalid edits retain the last valid search.
#[derive(Default)]
pub(crate) struct Filter(RefCell<Option<Results>>);

#[derive(Clone)]
pub(crate) struct Results {
    input: String,
    last_good: String,
    revision: u64,
    pub(crate) indices: Rc<[usize]>,
    pub(crate) error: Option<&'static str>,
    pub(crate) generation: u64,
}

impl Filter {
    /// Re-evaluate only when the query or source revision changes.
    pub(crate) fn results(
        &self,
        query: &str,
        revision: u64,
        find: impl FnOnce(&Pattern) -> Vec<usize>,
    ) -> Results {
        // Invalid pastes can be arbitrarily long. The parser only needs
        // 257 characters to reject them; don't retain copies of the rest.
        let query = query
            .char_indices()
            .nth(257)
            .map_or(query, |(end, _)| &query[..end]);
        let mut cache = self.0.borrow_mut();
        if let Some(previous) = cache
            .as_ref()
            .filter(|r| r.input == query && r.revision == revision)
        {
            return previous.clone();
        }
        let parsed = Pattern::parse(query);
        let error = parsed.as_ref().err().copied();
        let last_good = if error.is_none() {
            query.to_owned()
        } else {
            cache
                .as_ref()
                .map(|r| r.last_good.clone())
                .unwrap_or_default()
        };
        let (indices, generation) =
            match cache
                .as_ref()
                .filter(|r| r.last_good == last_good && r.revision == revision)
            {
                Some(previous) => (previous.indices.clone(), previous.generation),
                None => (
                    find(&parsed.unwrap_or_else(|_| {
                        Pattern::parse(&last_good).expect("valid cached query")
                    }))
                    .into(),
                    cache.as_ref().map_or(0, |r| r.generation.wrapping_add(1)),
                ),
            };
        let results = Results {
            input: query.into(),
            last_good,
            revision,
            indices,
            error,
            generation,
        };
        *cache = Some(results.clone());
        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Exact parser and matching assertions (private hot path).
    #[test]
    fn literal_substrings_whole_field_globs_and_ascii_case() {
        for (query, field, fold, expected) in [
            ("team", "north-TEAM", true, true),
            ("team*", "north-team", true, false),
            ("TEAM**", "team-blue", true, true),
            ("*review*", "needs-review-now", true, true),
            ("report-?.age", "report-☃.age", true, true),
            ("report-?.age", "report-42.age", true, false),
            (r"draft\?.age", "my-draft?.age", true, true),
            ("[a]", "x[a]", true, true),
            ("[a]*", "ax", true, false),
            ("sha*", "SHA", false, false),
            ("é", "É", true, false),
            ("*", "", true, true),
        ] {
            assert_eq!(
                Pattern::parse(query).unwrap().matches(field, fold),
                expected,
                "{query} / {field}"
            );
        }
        for query in [r"x\", r"\a", &"?".repeat(257)] {
            assert!(Pattern::parse(query).is_err());
        }
    }
}
