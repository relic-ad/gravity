//! Structured config file parsers for cargo `config.files` rules (`json`,
//! `yaml`, `ini`, `xml`), matching how Pterodactyl eggs address keys: dotted paths
//! such as `settings.port`, array indexes such as `listeners[0].host`, and
//! `*` for every child of an object or array.

use std::collections::BTreeMap;

use anyhow::{Context, Result};

/// One step of a key path.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Segment {
    Key(String),
    Index(usize),
    Any,
}

/// Splits `listeners[0].host` into `listeners`, `0`, `host`.
fn parse_path(path: &str) -> Vec<Segment> {
    let mut segments = Vec::new();

    for part in path.split('.').filter(|part| !part.is_empty()) {
        let (name, mut rest) = match part.find('[') {
            Some(position) => (&part[..position], &part[position..]),
            None => (part, ""),
        };

        if name == "*" {
            segments.push(Segment::Any);
        } else if !name.is_empty() {
            segments.push(Segment::Key(name.to_string()));
        }

        while let Some(open) = rest.strip_prefix('[') {
            let Some(close) = open.find(']') else {
                break;
            };
            match &open[..close] {
                "*" => segments.push(Segment::Any),
                index => {
                    if let Ok(index) = index.trim().parse() {
                        segments.push(Segment::Index(index));
                    }
                }
            }
            rest = &open[close + 1..];
        }
    }

    segments
}

/// What a replacement value becomes: `true`/`false` and numbers keep their
/// type, as Wings writes them, everything else stays a string.
enum Scalar<'a> {
    Bool(bool),
    Integer(i64),
    Float(f64),
    Text(&'a str),
}

fn scalar(value: &str) -> Scalar<'_> {
    match value {
        "true" => Scalar::Bool(true),
        "false" => Scalar::Bool(false),
        _ => {
            if let Ok(integer) = value.parse::<i64>() {
                // Keep leading zeros ("007") and signs ("+1") as text.
                if integer.to_string() == value {
                    return Scalar::Integer(integer);
                }
            }
            match value.parse::<f64>() {
                Ok(float) if float.is_finite() && value.contains('.') && !value.ends_with('.') => {
                    Scalar::Float(float)
                }
                _ => Scalar::Text(value),
            }
        }
    }
}

/// The operations the path setter needs from a document tree.
trait Tree: Sized {
    fn is_null(&self) -> bool;
    fn make_object(&mut self);
    fn child_mut(&mut self, key: &str, create: bool) -> Option<&mut Self>;
    fn index_mut(&mut self, index: usize) -> Option<&mut Self>;
    fn children_mut(&mut self) -> Vec<&mut Self>;
    fn set(&mut self, value: &str);
}

fn set_path<T: Tree>(node: &mut T, path: &[Segment], value: &str) {
    let Some((first, rest)) = path.split_first() else {
        node.set(value);
        return;
    };

    match first {
        Segment::Key(key) => {
            // Missing keys are only created when the rest of the path can be
            // created too; an index or wildcard needs data that is there.
            let create = rest
                .iter()
                .all(|segment| matches!(segment, Segment::Key(_)));
            if node.is_null() && create {
                node.make_object();
            }
            if let Some(child) = node.child_mut(key, create) {
                set_path(child, rest, value);
            }
        }
        Segment::Index(index) => {
            if let Some(child) = node.index_mut(*index) {
                set_path(child, rest, value);
            }
        }
        Segment::Any => {
            for child in node.children_mut() {
                set_path(child, rest, value);
            }
        }
    }
}

impl Tree for serde_json::Value {
    fn is_null(&self) -> bool {
        self.is_null()
    }

    fn make_object(&mut self) {
        *self = serde_json::Value::Object(serde_json::Map::new());
    }

    fn child_mut(&mut self, key: &str, create: bool) -> Option<&mut Self> {
        let object = self.as_object_mut()?;
        if create && !object.contains_key(key) {
            object.insert(key.to_string(), serde_json::Value::Null);
        }
        object.get_mut(key)
    }

    fn index_mut(&mut self, index: usize) -> Option<&mut Self> {
        self.as_array_mut()?.get_mut(index)
    }

    fn children_mut(&mut self) -> Vec<&mut Self> {
        match self {
            serde_json::Value::Object(object) => object.values_mut().collect(),
            serde_json::Value::Array(array) => array.iter_mut().collect(),
            _ => Vec::new(),
        }
    }

    fn set(&mut self, value: &str) {
        *self = match scalar(value) {
            Scalar::Bool(boolean) => serde_json::Value::Bool(boolean),
            Scalar::Integer(integer) => serde_json::Value::from(integer),
            Scalar::Float(float) => serde_json::Value::from(float),
            Scalar::Text(text) => serde_json::Value::String(text.to_string()),
        };
    }
}

impl Tree for serde_yaml::Value {
    fn is_null(&self) -> bool {
        self.is_null()
    }

    fn make_object(&mut self) {
        *self = serde_yaml::Value::Mapping(serde_yaml::Mapping::new());
    }

    fn child_mut(&mut self, key: &str, create: bool) -> Option<&mut Self> {
        let mapping = self.as_mapping_mut()?;
        let key = serde_yaml::Value::String(key.to_string());
        if create && !mapping.contains_key(&key) {
            mapping.insert(key.clone(), serde_yaml::Value::Null);
        }
        mapping.get_mut(&key)
    }

    fn index_mut(&mut self, index: usize) -> Option<&mut Self> {
        self.as_sequence_mut()?.get_mut(index)
    }

    fn children_mut(&mut self) -> Vec<&mut Self> {
        match self {
            serde_yaml::Value::Mapping(mapping) => mapping.values_mut().collect(),
            serde_yaml::Value::Sequence(sequence) => sequence.iter_mut().collect(),
            _ => Vec::new(),
        }
    }

    fn set(&mut self, value: &str) {
        *self = match scalar(value) {
            Scalar::Bool(boolean) => serde_yaml::Value::Bool(boolean),
            Scalar::Integer(integer) => serde_yaml::Value::from(integer),
            Scalar::Float(float) => serde_yaml::Value::from(float),
            Scalar::Text(text) => serde_yaml::Value::String(text.to_string()),
        };
    }
}

/// Applies `replacements` (key path to value) to a JSON document. An empty
/// document starts as an empty object.
pub fn apply_json(existing: &str, replacements: &BTreeMap<String, String>) -> Result<String> {
    let mut document: serde_json::Value = if existing.trim().is_empty() {
        serde_json::Value::Object(serde_json::Map::new())
    } else {
        serde_json::from_str(existing).context("the file is not valid JSON")?
    };

    for (path, value) in replacements {
        set_path(&mut document, &parse_path(path), value);
    }

    Ok(serde_json::to_string_pretty(&document)? + "\n")
}

/// Applies `replacements` to a YAML document. Comments are not kept, as with
/// Wings' YAML parser.
pub fn apply_yaml(existing: &str, replacements: &BTreeMap<String, String>) -> Result<String> {
    let mut document: serde_yaml::Value = if existing.trim().is_empty() {
        serde_yaml::Value::Mapping(serde_yaml::Mapping::new())
    } else {
        serde_yaml::from_str(existing).context("the file is not valid YAML")?
    };

    for (path, value) in replacements {
        set_path(&mut document, &parse_path(path), value);
    }

    Ok(serde_yaml::to_string(&document)?)
}

/// Applies `replacements` to an INI file, editing lines in place so comments
/// and layout survive. `section.key` addresses a key in `[section]`; a key
/// without a dot lives before the first section.
pub fn apply_ini(existing: &str, replacements: &BTreeMap<String, String>) -> String {
    let mut lines: Vec<String> = existing.lines().map(str::to_string).collect();

    for (path, value) in replacements {
        let (section, key) = match path.split_once('.') {
            Some((section, key)) => (section.trim(), key.trim()),
            None => ("", path.trim()),
        };

        if key.is_empty() {
            continue;
        }

        set_ini_value(&mut lines, section, key, value);
    }

    let mut contents = lines.join("\n");
    contents.push('\n');
    contents
}

fn ini_section_name(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    trimmed
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .map(str::trim)
}

fn set_ini_value(lines: &mut Vec<String>, section: &str, key: &str, value: &str) {
    let mut current = "";
    let mut section_found = section.is_empty();
    // Where a missing key goes: after the last line of its section.
    let mut insert_at = if section.is_empty() {
        lines
            .iter()
            .position(|line| ini_section_name(line).is_some())
            .unwrap_or(lines.len())
    } else {
        lines.len()
    };

    for (index, line) in lines.iter_mut().enumerate() {
        if let Some(name) = ini_section_name(line) {
            if current == section && section_found && !section.is_empty() {
                // Leaving the target section without finding the key.
                break;
            }
            current = if name == section { section } else { "\u{0}" };
            if name == section {
                section_found = true;
                insert_at = index + 1;
            }
            continue;
        }

        if current != section {
            continue;
        }

        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }

        if let Some((current_key, _)) = line.split_once('=') {
            if current_key.trim() == key {
                let separator = if line.contains(" = ") { " = " } else { "=" };
                *line = format!("{key}{separator}{value}");
                return;
            }
            insert_at = index + 1;
        }
    }

    if section_found {
        lines.insert(insert_at.min(lines.len()), format!("{key}={value}"));
    } else {
        if lines.last().is_some_and(|line| !line.trim().is_empty()) {
            lines.push(String::new());
        }
        lines.push(format!("[{section}]"));
        lines.push(format!("{key}={value}"));
    }
}

/// Applies `replacements` to an XML document. `Server.Port` sets the text of
/// `<Port>` inside the root `<Server>`, creating missing elements; a last
/// segment of `@name` sets an attribute instead (`Server.Listener.@port`).
/// Comments inside the root element survive; the declaration is rewritten.
pub fn apply_xml(existing: &str, replacements: &BTreeMap<String, String>) -> Result<String> {
    let mut root: Option<xmltree::Element> = if existing.trim().is_empty() {
        None
    } else {
        let config = xmltree::ParserConfig::new()
            .trim_whitespace(true)
            .whitespace_to_characters(true)
            .ignore_comments(false);
        Some(
            xmltree::Element::parse_with_config(existing.as_bytes(), config)
                .context("the file is not valid XML")?,
        )
    };

    for (path, value) in replacements {
        let segments: Vec<&str> = path.split('.').map(str::trim).collect();
        if segments.iter().any(|segment| segment.is_empty()) {
            continue;
        }
        let (attribute, elements) = match segments.split_last() {
            Some((last, rest)) if last.starts_with('@') => (Some(&last[1..]), rest),
            _ => (None, segments.as_slice()),
        };
        let Some((root_name, children)) = elements.split_first() else {
            continue;
        };

        let element = root.get_or_insert_with(|| xmltree::Element::new(root_name));
        if element.name != *root_name {
            continue;
        }

        let mut element = element;
        for name in children {
            if element.get_child(*name).is_none() {
                element
                    .children
                    .push(xmltree::XMLNode::Element(xmltree::Element::new(name)));
            }
            element = element.get_mut_child(*name).expect("the child exists");
        }

        match attribute {
            Some(attribute) if !attribute.is_empty() => {
                element
                    .attributes
                    .insert(attribute.to_string(), value.clone());
            }
            Some(_) => {}
            None => {
                element.children.retain(|node| {
                    !matches!(node, xmltree::XMLNode::Text(_) | xmltree::XMLNode::CData(_))
                });
                element
                    .children
                    .insert(0, xmltree::XMLNode::Text(value.clone()));
            }
        }
    }

    let Some(root) = root else {
        return Ok(existing.to_string());
    };
    let mut output = Vec::new();
    root.write_with_config(
        &mut output,
        xmltree::EmitterConfig::new()
            .perform_indent(true)
            .indent_string("  "),
    )
    .context("failed to write the XML document")?;

    Ok(String::from_utf8(output).context("the XML document is not UTF-8")? + "\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect()
    }

    #[test]
    fn paths_split_into_keys_indexes_and_wildcards() {
        assert_eq!(
            parse_path("listeners[0].host"),
            vec![
                Segment::Key("listeners".into()),
                Segment::Index(0),
                Segment::Key("host".into())
            ]
        );
        assert_eq!(
            parse_path("servers.*.address"),
            vec![
                Segment::Key("servers".into()),
                Segment::Any,
                Segment::Key("address".into())
            ]
        );
        assert_eq!(
            parse_path("a[*]"),
            vec![Segment::Key("a".into()), Segment::Any]
        );
    }

    #[test]
    fn json_values_are_set_with_their_types() {
        let existing = r#"{"server": {"port": 1, "name": "old"}, "list": [{"x": 1}, {"x": 2}]}"#;
        let updated = apply_json(
            existing,
            &rules(&[
                ("server.port", "25565"),
                ("server.online", "true"),
                ("server.name", "Skyport 007"),
                ("server.ratio", "1.5"),
                ("list[1].x", "9"),
                ("new.nested.key", "007"),
                ("list[5].x", "1"),
            ]),
        )
        .unwrap();
        let value: serde_json::Value = serde_json::from_str(&updated).unwrap();

        assert_eq!(value["server"]["port"], 25565);
        assert_eq!(value["server"]["online"], true);
        assert_eq!(value["server"]["name"], "Skyport 007");
        assert_eq!(value["server"]["ratio"], 1.5);
        assert_eq!(value["list"][0]["x"], 1);
        assert_eq!(value["list"][1]["x"], 9);
        assert_eq!(value["new"]["nested"]["key"], "007");
        assert_eq!(value["list"].as_array().unwrap().len(), 2);

        // A path through a missing array adds nothing.
        let untouched = apply_json("{}", &rules(&[("listeners[0].host", "x")])).unwrap();
        assert_eq!(untouched, "{}\n");
    }

    #[test]
    fn json_wildcards_reach_every_child_and_empty_files_start_empty() {
        let updated = apply_json(
            r#"{"servers": {"a": {"host": "x"}, "b": {"host": "y"}}}"#,
            &rules(&[("servers.*.host", "0.0.0.0")]),
        )
        .unwrap();
        let value: serde_json::Value = serde_json::from_str(&updated).unwrap();
        assert_eq!(value["servers"]["a"]["host"], "0.0.0.0");
        assert_eq!(value["servers"]["b"]["host"], "0.0.0.0");

        let fresh = apply_json("", &rules(&[("port", "1")])).unwrap();
        assert_eq!(fresh, "{\n  \"port\": 1\n}\n");

        assert!(apply_json("{nope", &rules(&[("port", "1")])).is_err());
    }

    #[test]
    fn yaml_follows_bungeecord_style_paths() {
        let existing =
            "listeners:\n- host: 0.0.0.0:25577\n  query_port: 25577\nonline_mode: true\n";
        let updated = apply_yaml(
            existing,
            &rules(&[
                ("listeners[0].host", "0.0.0.0:25565"),
                ("listeners[0].query_port", "25565"),
                ("online_mode", "false"),
            ]),
        )
        .unwrap();
        let value: serde_yaml::Value = serde_yaml::from_str(&updated).unwrap();

        assert_eq!(
            value["listeners"][0]["host"],
            serde_yaml::Value::from("0.0.0.0:25565")
        );
        assert_eq!(
            value["listeners"][0]["query_port"],
            serde_yaml::Value::from(25565)
        );
        assert_eq!(value["online_mode"], serde_yaml::Value::Bool(false));

        let fresh = apply_yaml("", &rules(&[("server.port", "7777")])).unwrap();
        assert_eq!(fresh, "server:\n  port: 7777\n");
        assert!(apply_yaml("a: [unclosed", &rules(&[("a", "1")])).is_err());
    }

    #[test]
    fn ini_keys_are_edited_in_place_and_added_where_missing() {
        let existing = "; global\nname = old\n\n[Server]\nPort=1\n# keep me\n\n[Other]\nPort=5\n";
        let updated = apply_ini(
            existing,
            &rules(&[
                ("name", "Skyport"),
                ("Server.Port", "27015"),
                ("Server.MaxPlayers", "16"),
                ("Fresh.Key", "yes"),
                ("top", "1"),
            ]),
        );

        assert_eq!(
            updated,
            "; global\nname = Skyport\ntop=1\n\n[Server]\nPort=27015\nMaxPlayers=16\n# keep me\n\n[Other]\nPort=5\n\n[Fresh]\nKey=yes\n"
        );
        assert_eq!(apply_ini("", &rules(&[("S.k", "v")])), "[S]\nk=v\n");
    }

    #[test]
    fn xml_elements_and_attributes_are_set_and_created() {
        let existing = r#"<?xml version="1.0" encoding="UTF-8"?>
<Settings>
  <!-- keep me -->
  <Server>
    <Port>7777</Port>
    <Name>old</Name>
  </Server>
</Settings>
"#;
        let updated = apply_xml(
            existing,
            &rules(&[
                ("Settings.Server.Port", "25565"),
                ("Settings.Server.Query.@port", "27015"),
                ("Settings.Server.Motd", "A & B <3"),
                ("Other.Root", "ignored"),
                ("Settings..Broken", "ignored"),
            ]),
        )
        .expect("valid xml");

        assert!(updated.contains("<!-- keep me -->"), "{updated}");
        assert!(updated.contains("<Port>25565</Port>"), "{updated}");
        assert!(updated.contains("<Name>old</Name>"), "{updated}");
        assert!(
            updated.contains(r#"<Query port="27015" />"#)
                || updated.contains(r#"<Query port="27015"/>"#),
            "{updated}"
        );
        assert!(
            updated.contains("<Motd>A &amp; B &lt;3</Motd>"),
            "{updated}"
        );
        assert!(!updated.contains("ignored"), "{updated}");

        let reparsed =
            apply_xml(&updated, &rules(&[("Settings.Server.Port", "1")])).expect("still valid");
        assert!(reparsed.contains("<Port>1</Port>"));
        assert!(
            apply_xml(
                "<Settings><Unclosed></Settings>",
                &rules(&[("Settings.A", "1")])
            )
            .is_err()
        );
    }

    #[test]
    fn xml_documents_start_from_the_first_root_named() {
        let created = apply_xml(
            "",
            &rules(&[("Config.Port", "1"), ("Config.@version", "2")]),
        )
        .expect("created");
        assert!(created.contains(r#"<Config version="2">"#), "{created}");
        assert!(created.contains("<Port>1</Port>"), "{created}");
        assert_eq!(
            apply_xml("  ", &BTreeMap::new()).expect("nothing to do"),
            "  "
        );
    }
}
