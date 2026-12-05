//! Cargo `file_denylist` matching.
//!
//! Patterns follow gitignore (and Pterodactyl egg) conventions, evaluated
//! against paths relative to the volume root:
//!
//! - a pattern without a `/` (other than a trailing one) matches the name at
//!   any depth (`*.jar`, `server.properties`); with a `/` it is anchored to
//!   the volume root (`/config/secret.yml`, `plugins/*.jar`)
//! - a trailing `/` only matches directories
//! - `*` and `?` never cross `/`, `**` does (`**/`, `/**/` and `/**` forms),
//!   `[a-z]`/`[!a-z]` are character classes and `\` escapes
//! - `!pattern` re-allows a path matched by an earlier pattern (the last
//!   matching pattern wins)
//! - a denied directory denies everything below it (a child cannot be
//!   re-allowed, as in gitignore)
//! - empty lines and lines starting with `#` are ignored

use std::ffi::OsStr;
use std::io;

use crate::volume_fs::{Dir, EntryKind, MAX_TREE_DEPTH};

#[derive(Clone, Debug, Default)]
pub struct Denylist {
    rules: Vec<Rule>,
}

#[derive(Clone, Debug)]
struct Rule {
    pattern: Vec<u8>,
    negated: bool,
    directory_only: bool,
    anchored: bool,
}

impl Denylist {
    pub fn new(patterns: &[String]) -> Self {
        let rules = patterns
            .iter()
            .filter_map(|pattern| Rule::parse(pattern))
            .collect();

        Self { rules }
    }

    /// Whether `path` (relative to the volume root, `/`-separated) or one of
    /// its parent directories is denied.
    pub fn is_denied(&self, path: &str, is_dir: bool) -> bool {
        if self.rules.is_empty() {
            return false;
        }

        let components = path
            .split('/')
            .filter(|component| !component.is_empty() && *component != ".")
            .collect::<Vec<_>>();

        (1..=components.len()).any(|length| {
            let prefix = components[..length].join("/");
            let prefix_is_dir = length < components.len() || is_dir;
            self.matches(&prefix, prefix_is_dir)
        })
    }

    fn matches(&self, path: &str, is_dir: bool) -> bool {
        let mut denied = false;

        for rule in &self.rules {
            if rule.directory_only && !is_dir {
                continue;
            }

            let subject = if rule.anchored {
                path
            } else {
                path.rsplit('/').next().unwrap_or(path)
            };

            if glob(&rule.pattern, subject.as_bytes()) {
                denied = !rule.negated;
            }
        }

        denied
    }

    /// Returns the first denied path in the tree rooted at `name` (inside
    /// `parent`), whose volume-relative path is `path`. Directories are
    /// descended without following symlinks.
    pub fn first_denied_in_tree(
        &self,
        parent: &Dir,
        name: &OsStr,
        path: &str,
    ) -> io::Result<Option<String>> {
        if self.rules.is_empty() {
            return Ok(None);
        }

        self.first_denied_at_depth(parent, name, path, 0)
    }

    fn first_denied_at_depth(
        &self,
        parent: &Dir,
        name: &OsStr,
        path: &str,
        depth: usize,
    ) -> io::Result<Option<String>> {
        if depth > MAX_TREE_DEPTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the directory tree is too deep",
            ));
        }

        let Some(stat) = parent.try_stat(name)? else {
            return Ok(None);
        };
        let is_dir = stat.kind == EntryKind::Dir;

        if self.is_denied(path, is_dir) {
            return Ok(Some(path.to_string()));
        }

        if is_dir {
            let directory = parent.open_dir(name)?;
            for (child, _) in directory.entries()? {
                let child_path = format!("{path}/{}", child.to_string_lossy());
                if let Some(denied) =
                    self.first_denied_at_depth(&directory, &child, &child_path, depth + 1)?
                {
                    return Ok(Some(denied));
                }
            }
        }

        Ok(None)
    }
}

impl Rule {
    fn parse(raw: &str) -> Option<Rule> {
        let mut pattern = raw.trim();

        if pattern.is_empty() || pattern.starts_with('#') {
            return None;
        }

        let negated = pattern.starts_with('!');
        if negated {
            pattern = &pattern[1..];
        }

        let directory_only = pattern.ends_with('/');
        let pattern = pattern.trim_end_matches('/');
        let anchored = pattern.contains('/');
        let pattern = pattern.trim_start_matches('/');

        if pattern.is_empty() {
            return None;
        }

        Some(Rule {
            pattern: pattern.as_bytes().to_vec(),
            negated,
            directory_only,
            anchored,
        })
    }
}

/// Glob match where `*`/`?` stay within one path segment and `**` spans
/// segments.
fn glob(pattern: &[u8], subject: &[u8]) -> bool {
    match pattern.first() {
        None => subject.is_empty(),
        Some(b'*') if pattern.get(1) == Some(&b'*') => {
            let rest = &pattern[2..];

            if rest.is_empty() {
                return true;
            }

            if let Some(after_slash) = rest.strip_prefix(b"/") {
                // `**/` matches zero or more whole directories.
                return (0..=subject.len()).any(|index| {
                    (index == 0 || subject[index - 1] == b'/')
                        && glob(after_slash, &subject[index..])
                });
            }

            (0..=subject.len()).any(|index| glob(rest, &subject[index..]))
        }
        Some(b'*') => {
            let rest = &pattern[1..];
            let mut index = 0;

            loop {
                if glob(rest, &subject[index..]) {
                    return true;
                }
                if index == subject.len() || subject[index] == b'/' {
                    return false;
                }
                index += 1;
            }
        }
        Some(b'?') => {
            !subject.is_empty() && subject[0] != b'/' && glob(&pattern[1..], &subject[1..])
        }
        Some(b'[') => match parse_class(&pattern[1..]) {
            Some((class, consumed)) => {
                !subject.is_empty()
                    && subject[0] != b'/'
                    && class.matches(subject[0])
                    && glob(&pattern[1 + consumed..], &subject[1..])
            }
            None => literal(b'[', &pattern[1..], subject),
        },
        Some(b'\\') if pattern.len() > 1 => literal(pattern[1], &pattern[2..], subject),
        Some(&byte) => literal(byte, &pattern[1..], subject),
    }
}

fn literal(byte: u8, rest: &[u8], subject: &[u8]) -> bool {
    subject.first() == Some(&byte) && glob(rest, &subject[1..])
}

struct Class {
    negated: bool,
    ranges: Vec<(u8, u8)>,
}

impl Class {
    fn matches(&self, byte: u8) -> bool {
        self.ranges
            .iter()
            .any(|&(low, high)| low <= byte && byte <= high)
            != self.negated
    }
}

/// Parses a `[...]` class (after the `[`); returns it and the bytes consumed
/// including the closing `]`.
fn parse_class(pattern: &[u8]) -> Option<(Class, usize)> {
    let mut index = 0;
    let negated = matches!(pattern.first(), Some(b'!') | Some(b'^'));
    if negated {
        index += 1;
    }

    let mut ranges = Vec::new();
    let mut first = true;

    while index < pattern.len() {
        let byte = pattern[index];

        if byte == b']' && !first {
            return Some((Class { negated, ranges }, index + 1));
        }
        first = false;

        let low = if byte == b'\\' && index + 1 < pattern.len() {
            index += 1;
            pattern[index]
        } else {
            byte
        };

        if pattern.get(index + 1) == Some(&b'-')
            && pattern.get(index + 2).is_some_and(|&high| high != b']')
        {
            ranges.push((low, pattern[index + 2]));
            index += 3;
        } else {
            ranges.push((low, low));
            index += 1;
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn denylist(patterns: &[&str]) -> Denylist {
        Denylist::new(&patterns.iter().map(|p| p.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn unanchored_names_match_at_any_depth() {
        let list = denylist(&["server.properties", "*.jar"]);

        assert!(list.is_denied("server.properties", false));
        assert!(list.is_denied("config/server.properties", false));
        assert!(list.is_denied("plugins/WorldEdit.jar", false));
        assert!(!list.is_denied("server.properties.bak", false));
        assert!(!list.is_denied("plugins/readme.txt", false));
        assert!(!denylist(&[]).is_denied("anything", false));
    }

    #[test]
    fn anchored_patterns_and_globstars() {
        let list = denylist(&[
            "/config/secret.yml",
            "plugins/*.jar",
            "logs/**/*.gz",
            "data/**",
        ]);

        assert!(list.is_denied("config/secret.yml", false));
        assert!(!list.is_denied("other/config/secret.yml", false));
        assert!(list.is_denied("plugins/a.jar", false));
        assert!(
            !list.is_denied("plugins/sub/a.jar", false),
            "* must not cross /"
        );
        assert!(list.is_denied("logs/a.gz", false));
        assert!(list.is_denied("logs/2024/01/a.gz", false));
        assert!(list.is_denied("data/x/y", false));
        assert!(!list.is_denied("data", true));
        assert!(denylist(&["**/cache"]).is_denied("a/b/cache", true));
    }

    #[test]
    fn negation_directories_and_parents() {
        let list = denylist(&["*.jar", "!server.jar", "secrets/", "# comment", ""]);

        assert!(list.is_denied("plugins/a.jar", false));
        assert!(!list.is_denied("server.jar", false));
        assert!(list.is_denied("secrets", true));
        assert!(
            !list.is_denied("secrets", false),
            "trailing / only matches directories"
        );
        assert!(
            list.is_denied("secrets/inner/file.txt", false),
            "denied parent denies children"
        );

        // A child of a denied directory cannot be re-allowed.
        let list = denylist(&["config/", "!config/allowed.yml"]);
        assert!(list.is_denied("config/allowed.yml", false));
    }

    #[test]
    fn character_classes_and_escapes() {
        let list = denylist(&["file[0-9].txt", "[!a]bc", "\\!important", "what?.log"]);

        assert!(list.is_denied("file3.txt", false));
        assert!(!list.is_denied("filex.txt", false));
        assert!(list.is_denied("xbc", false));
        assert!(!list.is_denied("abc", false));
        assert!(list.is_denied("!important", false));
        assert!(list.is_denied("whatx.log", false));
        assert!(!list.is_denied("what/.log", false));
    }
}
