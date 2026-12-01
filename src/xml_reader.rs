//! A small, strict XML reader for the SRI's SOAP responses.
//!
//! Not a general XML parser. DTDs are refused (so no entity expansion, no
//! external entities), names are reduced to their local part (`ns2:foo` → `foo`,
//! the SRI's prefixes are not stable promises), and attributes are checked for
//! syntax and dropped. Text and CDATA of an element are joined into `text`.

use core::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XmlError(pub String);

impl fmt::Display for XmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for XmlError {}

fn err<T>(msg: impl Into<String>) -> Result<T, XmlError> {
    Err(XmlError(msg.into()))
}

/// Deeper than any SOAP response; a guard against stack exhaustion.
const MAX_DEPTH: usize = 32;
/// An authorized comprobante is at most 320 KB (ficha técnica §7.5), escaped
/// inside the response; 4 MiB leaves room without accepting anything.
const MAX_INPUT: usize = 4 << 20;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Node {
    /// Local name, without prefix.
    pub name: String,
    /// Direct text and CDATA, entities decoded, whitespace kept.
    pub text: String,
    pub children: Vec<Node>,
}

impl Node {
    pub fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|c| c.name == name)
    }

    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Node> {
        self.children.iter().filter(move |c| c.name == name)
    }

    /// First descendant (depth first, not `self`) with this name.
    pub fn find(&self, name: &str) -> Option<&Node> {
        self.children.iter().find_map(|c| {
            if c.name == name {
                Some(c)
            } else {
                c.find(name)
            }
        })
    }

    /// `text` without surrounding whitespace (the SRI pretty-prints some values).
    pub fn value(&self) -> &str {
        self.text.trim()
    }

    /// Trimmed text of a child, `None` when absent or empty.
    pub fn child_value(&self, name: &str) -> Option<&str> {
        self.child(name).map(Node::value).filter(|v| !v.is_empty())
    }
}

pub fn parse(input: &str) -> Result<Node, XmlError> {
    if input.len() > MAX_INPUT {
        return err("response too large");
    }
    let mut p = Parser {
        s: input.strip_prefix('\u{feff}').unwrap_or(input),
        i: 0,
    };
    p.misc()?;
    if !p.at("<") {
        return err("expected the root element");
    }
    let root = p.element(0)?;
    p.misc()?;
    if p.i != p.s.len() {
        return err("content after the root element");
    }
    Ok(root)
}

struct Parser<'a> {
    s: &'a str,
    i: usize,
}

impl<'a> Parser<'a> {
    fn rest(&self) -> &'a str {
        &self.s[self.i..]
    }

    fn at(&self, prefix: &str) -> bool {
        self.rest().starts_with(prefix)
    }

    fn skip_ws(&mut self) {
        let rest = self.rest();
        self.i += rest.len() - rest.trim_start_matches([' ', '\t', '\r', '\n']).len();
    }

    /// Moves past `end`, returning what came before it.
    fn until(&mut self, end: &str, what: &str) -> Result<&'a str, XmlError> {
        match self.rest().find(end) {
            Some(n) => {
                let s = &self.s[self.i..self.i + n];
                self.i += n + end.len();
                Ok(s)
            }
            None => err(format!("unterminated {what}")),
        }
    }

    /// Whitespace, comments and processing instructions (the XML declaration).
    fn misc(&mut self) -> Result<(), XmlError> {
        loop {
            self.skip_ws();
            if self.at("<?") {
                self.until("?>", "processing instruction")?;
            } else if self.at("<!--") {
                self.until("-->", "comment")?;
            } else if self.at("<!") {
                return err("DTDs are not accepted");
            } else {
                return Ok(());
            }
        }
    }

    fn name(&mut self) -> Result<&'a str, XmlError> {
        let rest = self.rest();
        let n = rest
            .find(|c: char| c.is_ascii_whitespace() || "/>=<\"'&".contains(c))
            .unwrap_or(rest.len());
        if n == 0 {
            return err("expected a name");
        }
        self.i += n;
        Ok(&rest[..n])
    }

    fn element(&mut self, depth: usize) -> Result<Node, XmlError> {
        if depth > MAX_DEPTH {
            return err("nested too deeply");
        }
        self.i += 1; // '<'
        let qname = self.name()?.to_owned();
        let mut node = Node {
            name: local(&qname).to_owned(),
            ..Node::default()
        };
        loop {
            self.skip_ws();
            if self.at("/>") {
                self.i += 2;
                return Ok(node);
            }
            if self.at(">") {
                self.i += 1;
                break;
            }
            self.name()?;
            self.skip_ws();
            if !self.at("=") {
                return err(format!("attribute without a value in <{qname}>"));
            }
            self.i += 1;
            self.skip_ws();
            let quote = match self.rest().chars().next() {
                Some(q @ ('"' | '\'')) => q,
                _ => return err(format!("unquoted attribute in <{qname}>")),
            };
            self.i += 1;
            let value = self.until(&quote.to_string(), "attribute")?;
            if value.contains('<') {
                return err(format!("'<' in an attribute of <{qname}>"));
            }
            decode(value)?;
        }
        loop {
            if self.at("</") {
                self.i += 2;
                let end = self.name()?;
                if end != qname {
                    return err(format!("<{qname}> closed by </{end}>"));
                }
                self.skip_ws();
                if !self.at(">") {
                    return err(format!("malformed </{qname}>"));
                }
                self.i += 1;
                return Ok(node);
            } else if self.at("<![CDATA[") {
                self.i += 9;
                let data = self.until("]]>", "CDATA section")?;
                node.text.push_str(data);
            } else if self.at("<!--") {
                self.until("-->", "comment")?;
            } else if self.at("<?") {
                self.until("?>", "processing instruction")?;
            } else if self.at("<!") {
                return err("DTDs are not accepted");
            } else if self.at("<") {
                node.children.push(self.element(depth + 1)?);
            } else if self.i == self.s.len() {
                return err(format!("<{qname}> is not closed"));
            } else {
                let rest = self.rest();
                let n = rest.find('<').unwrap_or(rest.len());
                node.text.push_str(&decode(&rest[..n])?);
                self.i += n;
            }
        }
    }
}

fn local(qname: &str) -> &str {
    qname.rsplit_once(':').map_or(qname, |(_, l)| l)
}

/// Decodes the five predefined entities and character references.
fn decode(s: &str) -> Result<String, XmlError> {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp + 1..];
        let Some(semi) = rest.find(';') else {
            return err("unterminated entity");
        };
        let entity = &rest[..semi];
        rest = &rest[semi + 1..];
        let c = match entity {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let code = if let Some(hex) = entity.strip_prefix("#x") {
                    u32::from_str_radix(hex, 16).ok()
                } else if let Some(dec) = entity.strip_prefix('#') {
                    dec.parse().ok()
                } else {
                    None
                };
                match code.and_then(char::from_u32) {
                    Some(c) if c != '\0' => c,
                    _ => return err(format!("unknown entity &{entity};")),
                }
            }
        };
        out.push(c);
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_elements_text_and_cdata() {
        let doc = parse(
            "\u{feff}<?xml version=\"1.0\"?>\n<!-- hi -->\n<a:root xmlns:a=\"urn:x\" k='v &amp; w'>\
             <b>  uno &lt;2&gt; &#233;&#xE9; </b><c/><b><![CDATA[<x>&amp;</x>]]> y</b></a:root>\n",
        )
        .unwrap();
        assert_eq!(doc.name, "root");
        assert_eq!(doc.child("b").unwrap().value(), "uno <2> éé");
        assert_eq!(
            doc.children_named("b").nth(1).unwrap().text,
            "<x>&amp;</x> y"
        );
        assert_eq!(
            doc.child("c").unwrap(),
            &Node {
                name: "c".into(),
                ..Node::default()
            }
        );
        assert_eq!(doc.child_value("c"), None);
    }

    #[test]
    fn finds_descendants() {
        let doc = parse("<r><a><b><t>1</t></b></a><t>2</t></r>").unwrap();
        assert_eq!(doc.find("t").unwrap().value(), "1");
        assert!(doc.find("r").is_none());
    }

    #[test]
    fn refuses_malformed_input() {
        for (input, why) in [
            ("", "expected the root element"),
            ("<a>", "<a> is not closed"),
            ("<a></b>", "<a> closed by </b>"),
            ("<a>x &nbsp; y</a>", "unknown entity &nbsp;"),
            ("<a>&#0;</a>", "unknown entity &#0;"),
            ("<a>& b</a>", "unterminated entity"),
            ("<a k=v/>", "unquoted attribute in <a>"),
            ("<a k/>", "attribute without a value in <a>"),
            ("<a/><b/>", "content after the root element"),
            ("<a><![CDATA[x</a>", "unterminated CDATA section"),
            (
                "<!DOCTYPE a [<!ENTITY e \"boom\">]><a>&e;</a>",
                "DTDs are not accepted",
            ),
        ] {
            assert_eq!(parse(input).unwrap_err().0, why, "{input}");
        }
        let deep = "<a>".repeat(40) + &"</a>".repeat(40);
        assert_eq!(parse(&deep).unwrap_err().0, "nested too deeply");
        let big = format!("<a>{}</a>", "x".repeat(MAX_INPUT));
        assert_eq!(parse(&big).unwrap_err().0, "response too large");
    }
}
