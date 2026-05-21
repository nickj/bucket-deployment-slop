pub fn first_tag_text(xml: &str, tag: &str) -> Option<String> {
    all_tag_texts(xml, tag).into_iter().next()
}

pub fn first_child_tag_text(xml: &str, parent_tag: &str, child_tag: &str) -> Option<String> {
    for parent in all_tag_contents(xml, parent_tag) {
        if let Some(value) = first_tag_text(parent, child_tag) {
            return Some(value);
        }
    }
    None
}

pub fn child_tag_texts(xml: &str, parent_tag: &str, child_tag: &str) -> Vec<String> {
    let mut out = Vec::new();
    for parent in all_tag_contents(xml, parent_tag) {
        out.extend(all_tag_texts(parent, child_tag));
    }
    out
}

pub fn all_tag_texts(xml: &str, tag: &str) -> Vec<String> {
    all_tag_contents(xml, tag)
        .into_iter()
        .map(unescape_xml)
        .collect()
}

fn all_tag_contents<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while let Some((content_start, content_end, close_end)) = find_tag_bounds(xml, tag, cursor) {
        out.push(&xml[content_start..content_end]);
        cursor = close_end;
    }
    out
}

fn find_tag_bounds(xml: &str, tag: &str, from: usize) -> Option<(usize, usize, usize)> {
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let bytes = xml.as_bytes();
    let mut search_from = from;

    while search_from < bytes.len() {
        let found = xml[search_from..].find(&open_prefix)?;
        let open_start = search_from + found;
        let boundary = open_start + open_prefix.len();
        let boundary_byte = bytes.get(boundary).copied();
        let is_boundary = matches!(
            boundary_byte,
            Some(b'>') | Some(b' ') | Some(b'\t') | Some(b'\n') | Some(b'\r')
        );

        if !is_boundary {
            search_from = open_start + 1;
            continue;
        }

        let open_end_rel = xml[boundary..].find('>')?;
        let open_end = boundary + open_end_rel;
        if bytes.get(open_end.wrapping_sub(1)) == Some(&b'/') {
            search_from = open_end + 1;
            continue;
        }

        let content_start = open_end + 1;
        let close_rel = xml[content_start..].find(&close_tag)?;
        let content_end = content_start + close_rel;
        let close_end = content_end + close_tag.len();
        return Some((content_start, content_end, close_end));
    }

    None
}

fn unescape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(entity_start_rel) = input[cursor..].find('&') {
        let entity_start = cursor + entity_start_rel;
        out.push_str(&input[cursor..entity_start]);

        let Some(entity_end_rel) = input[entity_start..].find(';') else {
            out.push_str(&input[entity_start..]);
            return out;
        };
        let entity_end = entity_start + entity_end_rel;
        let entity = &input[entity_start + 1..entity_end];
        match decode_entity(entity) {
            Some(ch) => out.push(ch),
            None => {
                out.push('&');
                out.push_str(entity);
                out.push(';');
            }
        }
        cursor = entity_end + 1;
    }

    out.push_str(&input[cursor..]);
    out
}

fn decode_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        _ => {
            if let Some(hex) = entity.strip_prefix("#x") {
                u32::from_str_radix(hex, 16).ok().and_then(char::from_u32)
            } else if let Some(dec) = entity.strip_prefix('#') {
                dec.parse::<u32>().ok().and_then(char::from_u32)
            } else {
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{child_tag_texts, first_child_tag_text, first_tag_text};

    #[test]
    fn extracts_tag_text() {
        let xml = "<Root><Name>bucket</Name></Root>";
        assert_eq!(first_tag_text(xml, "Name").as_deref(), Some("bucket"));
    }

    #[test]
    fn extracts_children_from_repeated_parents() {
        let xml = "<Root><Contents><Key>a</Key></Contents><Contents><Key>b</Key></Contents></Root>";
        assert_eq!(child_tag_texts(xml, "Contents", "Key"), vec!["a", "b"]);
    }

    #[test]
    fn unescapes_entities() {
        let xml = "<Root><Value>a&amp;b&#x2F;c</Value></Root>";
        assert_eq!(first_tag_text(xml, "Value").as_deref(), Some("a&b/c"));
    }

    #[test]
    fn finds_first_child() {
        let xml =
            "<Root><Invalidation><Id>abc</Id><Status>Completed</Status></Invalidation></Root>";
        assert_eq!(
            first_child_tag_text(xml, "Invalidation", "Status").as_deref(),
            Some("Completed")
        );
    }
}
