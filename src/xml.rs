//! A small XML tree that serializes straight to Canonical XML 1.0
//! (inclusive, without comments: `http://www.w3.org/TR/2001/REC-xml-c14n-20010315`).
//!
//! The SRI digests and verifies the canonical form of every signed node, so the
//! comprobante is written in that form from the start: the bytes we digest are
//! the bytes we send, and no general-purpose canonicalizer is needed.
//!
//! What C14N 1.0 asks of an output this writer controls entirely:
//! - empty elements as start/end tag pairs, never `<a/>`;
//! - namespace declarations first, by prefix, then attributes, by name;
//! - text escapes `& < >` and CR; attribute values escape `& < "` and TAB, LF, CR;
//! - a subtree carries every namespace in scope on its apex, including ones
//!   declared by ancestors outside it ([`Element::canonical_in`]).
//!
//! Supported subset: prefixed namespace declarations (`xmlns:p`) and unprefixed
//! attributes. Default namespaces and prefixed attributes are refused rather than
//! half-supported; nothing the SRI documents use needs them.

use core::fmt;
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum XmlError {
    /// A character XML 1.0 cannot carry, even escaped (control characters, U+FFFE, U+FFFF).
    InvalidChar(char),
    /// A default namespace or a prefixed attribute; see the module docs.
    UnsupportedAttribute(String),
}

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidChar(c) => {
                write!(f, "character U+{:04X} is not allowed in XML", *c as u32)
            }
            Self::UnsupportedAttribute(name) => write!(f, "attribute {name} is not supported"),
        }
    }
}

impl std::error::Error for XmlError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    Element(Element),
    Text(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Element {
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<Node>,
}

impl Element {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            attrs: Vec::new(),
            children: Vec::new(),
        }
    }

    /// `<name>text</name>`.
    pub fn leaf(name: impl Into<String>, text: impl Into<String>) -> Self {
        Self::new(name).text(text)
    }

    /// Sets an attribute, or a namespace declaration when `name` is `xmlns:prefix`.
    /// Order does not matter: serialization sorts them.
    pub fn attr(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.set_attr(name, value);
        self
    }

    pub fn set_attr(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let (name, value) = (name.into(), value.into());
        match self.attrs.iter_mut().find(|(n, _)| *n == name) {
            Some(slot) => slot.1 = value,
            None => self.attrs.push((name, value)),
        }
    }

    pub fn child(mut self, child: Element) -> Self {
        self.children.push(Node::Element(child));
        self
    }

    /// Adds the child only when there is one; for optional fields.
    pub fn child_opt(self, child: Option<Element>) -> Self {
        match child {
            Some(c) => self.child(c),
            None => self,
        }
    }

    pub fn text(mut self, text: impl Into<String>) -> Self {
        self.children.push(Node::Text(text.into()));
        self
    }

    pub fn push(&mut self, child: Element) {
        self.children.push(Node::Element(child));
    }

    /// Inserts at `index` among all child nodes, text included.
    pub fn insert(&mut self, index: usize, child: Element) {
        self.children.insert(index, Node::Element(child));
    }

    /// The `(prefix, uri)` namespace declarations this element makes itself.
    pub fn namespace_decls(&self) -> Vec<(&str, &str)> {
        self.attrs
            .iter()
            .filter_map(|(n, v)| n.strip_prefix("xmlns:").map(|p| (p, v.as_str())))
            .collect()
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn get_attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn children(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|n| match n {
            Node::Element(e) => Some(e),
            Node::Text(_) => None,
        })
    }

    pub fn children_mut(&mut self) -> impl Iterator<Item = &mut Element> {
        self.children.iter_mut().filter_map(|n| match n {
            Node::Element(e) => Some(e),
            Node::Text(_) => None,
        })
    }

    /// The canonical form of this element as a document root.
    pub fn canonical(&self) -> Result<String, XmlError> {
        self.canonical_in(&[])
    }

    /// The canonical form of this element as it appears inside a document, where
    /// `in_scope` are the `(prefix, uri)` namespace declarations its ancestors make.
    /// Inclusive C14N renders all of them on the apex, so a verifier digesting this
    /// node in place sees exactly these bytes.
    pub fn canonical_in(&self, in_scope: &[(&str, &str)]) -> Result<String, XmlError> {
        let declared: BTreeMap<String, String> = in_scope
            .iter()
            .map(|&(p, u)| (p.to_owned(), u.to_owned()))
            .collect();
        let mut out = String::new();
        self.write(&mut out, &declared, &BTreeMap::new())?;
        Ok(out)
    }

    /// `declared`: every namespace in scope here. `rendered`: those already written
    /// on an output ancestor, which C14N does not repeat.
    fn write(
        &self,
        out: &mut String,
        declared: &BTreeMap<String, String>,
        rendered: &BTreeMap<String, String>,
    ) -> Result<(), XmlError> {
        let mut declared = declared.clone();
        let mut attrs: Vec<(&str, &str)> = Vec::new();
        for (name, value) in &self.attrs {
            if let Some(prefix) = name.strip_prefix("xmlns:") {
                declared.insert(prefix.to_owned(), value.clone());
            } else if name == "xmlns" || name.contains(':') {
                return Err(XmlError::UnsupportedAttribute(name.clone()));
            } else {
                attrs.push((name, value));
            }
        }
        attrs.sort_unstable_by(|a, b| a.0.cmp(b.0));

        // BTreeMap iterates by prefix, which is C14N's order for namespace nodes.
        let mut rendered_here = rendered.clone();
        out.push('<');
        out.push_str(&self.name);
        for (prefix, uri) in &declared {
            if rendered.get(prefix) != Some(uri) {
                out.push_str(" xmlns:");
                out.push_str(prefix);
                out.push_str("=\"");
                escape_attr(out, uri)?;
                out.push('"');
                rendered_here.insert(prefix.clone(), uri.clone());
            }
        }
        for (name, value) in attrs {
            out.push(' ');
            out.push_str(name);
            out.push_str("=\"");
            escape_attr(out, value)?;
            out.push('"');
        }
        out.push('>');

        for child in &self.children {
            match child {
                Node::Element(e) => e.write(out, &declared, &rendered_here)?,
                Node::Text(t) => escape_text(out, t)?,
            }
        }

        out.push_str("</");
        out.push_str(&self.name);
        out.push('>');
        Ok(())
    }
}

fn check_char(c: char) -> Result<(), XmlError> {
    let ok = matches!(c, '\t' | '\n' | '\r') || (c >= ' ' && c != '\u{FFFE}' && c != '\u{FFFF}');
    if ok {
        Ok(())
    } else {
        Err(XmlError::InvalidChar(c))
    }
}

fn escape_text(out: &mut String, s: &str) -> Result<(), XmlError> {
    for c in s.chars() {
        check_char(c)?;
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(c),
        }
    }
    Ok(())
}

fn escape_attr(out: &mut String, s: &str) -> Result<(), XmlError> {
    for c in s.chars() {
        check_char(c)?;
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#x9;"),
            '\n' => out.push_str("&#xA;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(c),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_elements_are_start_end_pairs() {
        let doc = Element::new("a").child(Element::new("b"));
        assert_eq!(doc.canonical().unwrap(), "<a><b></b></a>");
    }

    #[test]
    fn attributes_sort_after_namespaces() {
        let doc = Element::new("p:a")
            .attr("version", "1.1.0")
            .attr("id", "comprobante")
            .attr("xmlns:p", "urn:p")
            .attr("xmlns:b", "urn:b");
        assert_eq!(
            doc.canonical().unwrap(),
            r#"<p:a xmlns:b="urn:b" xmlns:p="urn:p" id="comprobante" version="1.1.0"></p:a>"#
        );
    }

    #[test]
    fn escapes_text_and_attributes_per_c14n() {
        let doc = Element::new("a")
            .attr("v", "<&>\"\t\n\r'")
            .text("<&>\"\t\n\r'");
        assert_eq!(
            doc.canonical().unwrap(),
            "<a v=\"&lt;&amp;>&quot;&#x9;&#xA;&#xD;'\">&lt;&amp;&gt;\"\t\n&#xD;'</a>"
        );
    }

    #[test]
    fn keeps_non_ascii_text_as_is() {
        let doc = Element::leaf("razonSocial", "Peñafiel Ñandú, José");
        assert_eq!(
            doc.canonical().unwrap(),
            "<razonSocial>Peñafiel Ñandú, José</razonSocial>"
        );
    }

    #[test]
    fn rejects_characters_xml_cannot_carry() {
        for c in ['\0', '\u{8}', '\u{1F}', '\u{FFFE}'] {
            let text = Element::leaf("a", format!("x{c}"));
            assert_eq!(text.canonical(), Err(XmlError::InvalidChar(c)));
            let attr = Element::new("a").attr("v", format!("x{c}"));
            assert_eq!(attr.canonical(), Err(XmlError::InvalidChar(c)));
        }
    }

    #[test]
    fn refuses_unsupported_attributes() {
        let default_ns = Element::new("a").attr("xmlns", "urn:x");
        assert!(matches!(
            default_ns.canonical(),
            Err(XmlError::UnsupportedAttribute(_))
        ));
        let prefixed = Element::new("a").attr("xsi:type", "x");
        assert!(matches!(
            prefixed.canonical(),
            Err(XmlError::UnsupportedAttribute(_))
        ));
    }

    #[test]
    fn namespaces_are_not_repeated_on_descendants() {
        let doc = Element::new("ds:Signature")
            .attr("xmlns:ds", "urn:ds")
            .child(Element::new("ds:SignedInfo").attr("xmlns:ds", "urn:ds"));
        assert_eq!(
            doc.canonical().unwrap(),
            r#"<ds:Signature xmlns:ds="urn:ds"><ds:SignedInfo></ds:SignedInfo></ds:Signature>"#
        );
    }

    #[test]
    fn subtree_apex_carries_inherited_namespaces() {
        // etsi:SignedProperties sits under ds:Signature (xmlns:ds) and
        // etsi:QualifyingProperties (xmlns:etsi): both render on it when digested.
        let sp = Element::new("etsi:SignedProperties")
            .attr("Id", "SP")
            .child(Element::leaf("etsi:SigningTime", "t"));
        assert_eq!(
            sp.canonical_in(&[("ds", "urn:ds"), ("etsi", "urn:etsi")])
                .unwrap(),
            r#"<etsi:SignedProperties xmlns:ds="urn:ds" xmlns:etsi="urn:etsi" Id="SP"><etsi:SigningTime>t</etsi:SigningTime></etsi:SignedProperties>"#
        );
    }

    /// xmllint's C14N is an independent implementation: canonicalizing our
    /// output must change nothing.
    #[test]
    fn output_is_a_fixed_point_of_xmllint_c14n() {
        let Ok(xmllint) = which("xmllint") else {
            eprintln!("xmllint not installed, skipping");
            return;
        };
        let doc = Element::new("factura")
            .attr("version", "1.1.0")
            .attr("id", "comprobante")
            .child(Element::leaf("razonSocial", "A & B <C> \"D\" Ñandú\r\n"))
            .child(Element::new("vacio"))
            .child(
                Element::new("ds:Signature")
                    .attr("xmlns:ds", "urn:ds")
                    .attr("Id", "S\t1")
                    .child(
                        Element::new("etsi:Q")
                            .attr("xmlns:etsi", "urn:etsi")
                            .attr("Target", "#S"),
                    ),
            );
        let canonical = doc.canonical().unwrap();
        let dir = std::env::temp_dir().join(format!("sri-wasm-c14n-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("doc.xml");
        std::fs::write(&path, &canonical).unwrap();
        let out = std::process::Command::new(xmllint)
            .arg("--c14n")
            .arg(&path)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(String::from_utf8(out.stdout).unwrap(), canonical);
    }

    fn which(bin: &str) -> Result<std::path::PathBuf, ()> {
        std::env::var_os("PATH")
            .into_iter()
            .flat_map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
            .map(|d| d.join(bin))
            .find(|p| p.is_file())
            .ok_or(())
    }
}
