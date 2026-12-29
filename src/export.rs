//! Streaming encoders for exports and CLI output.

use crate::engine::{Column, Table, cell};
use anyhow::Result;
use datafusion::arrow::array::RecordBatch;
use datafusion::arrow::datatypes::Schema;
use serde_json::Value;
use std::borrow::Cow;

#[derive(Clone, Copy, PartialEq, Debug, clap::ValueEnum, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    /// Aligned columns for reading
    Table,
    /// Original log lines
    Raw,
    Csv,
    /// One JSON object per line
    Json,
}

pub struct Encoder {
    format: Format,
    /// Prefix cells a spreadsheet would run as a formula. Log content is attacker-controlled.
    excel_safe: bool,
    columns: Vec<String>,
}

impl Encoder {
    pub fn new(format: Format, excel_safe: bool, schema: &Schema) -> Self {
        Self { format, excel_safe, columns: schema.fields().iter().map(|f| f.name().clone()).collect() }
    }

    pub fn header(&self) -> Result<Vec<u8>> {
        if self.format != Format::Csv {
            return Ok(vec![]);
        }
        let mut w = csv::Writer::from_writer(Vec::new());
        w.write_record(self.columns.iter().map(|c| self.guard(c).into_owned()))?;
        Ok(w.into_inner()?)
    }

    pub fn batch(&self, b: &RecordBatch) -> Result<Vec<u8>> {
        let cols = Column::all(b)?;
        self.encode(b.num_rows(), |r, c| match cols[c].text(r) {
            Some(t) => Cell::Text(t),
            None => Cell::Value(cols[c].value(r)),
        })
    }

    /// Encode a table that is already in memory.
    pub fn table(format: Format, excel_safe: bool, t: &Table) -> Result<Vec<u8>> {
        let e = Self { format, excel_safe, columns: t.columns.clone() };
        let mut out = e.header()?;
        out.extend(e.encode(t.rows.len(), |r, c| Cell::Value(t.rows[r][c].clone()))?);
        Ok(out)
    }

    fn encode<'a>(&self, rows: usize, get: impl Fn(usize, usize) -> Cell<'a>) -> Result<Vec<u8>> {
        let n = self.columns.len();
        let mut out = Vec::new();
        match self.format {
            Format::Csv => {
                let mut w = csv::Writer::from_writer(out);
                for r in 0..rows {
                    for c in 0..n {
                        w.write_field(self.guard(&get(r, c).text()).as_bytes())?;
                    }
                    w.write_record(None::<&[u8]>)?;
                }
                out = w.into_inner()?;
            }
            Format::Json => {
                let keys = self.columns.iter().map(serde_json::to_string).collect::<Result<Vec<_>, _>>()?;
                for r in 0..rows {
                    let mut sep = b'{';
                    for (c, key) in keys.iter().enumerate() {
                        let v = get(r, c);
                        if matches!(v, Cell::Value(Value::Null)) {
                            continue;
                        }
                        out.push(sep);
                        sep = b',';
                        out.extend_from_slice(key.as_bytes());
                        out.push(b':');
                        match v {
                            Cell::Text(t) => serde_json::to_writer(&mut out, t)?,
                            Cell::Value(v) => serde_json::to_writer(&mut out, &v)?,
                        }
                    }
                    out.extend_from_slice(if sep == b'{' { b"{}\n" } else { b"}\n" });
                }
            }
            Format::Raw | Format::Table => {
                for r in 0..rows {
                    for c in 0..n {
                        if c > 0 {
                            out.push(b'\t');
                        }
                        out.extend_from_slice(get(r, c).text().as_bytes());
                    }
                    out.push(b'\n');
                }
            }
        }
        Ok(out)
    }

    fn guard<'c>(&self, c: &'c str) -> Cow<'c, str> {
        let risky = self.excel_safe && c.starts_with(['=', '+', '-', '@', '\t', '\r']) && c.parse::<f64>().is_err();
        if risky { format!("'{c}").into() } else { c.into() }
    }
}

enum Cell<'a> {
    Text(&'a str),
    Value(Value),
}

impl Cell<'_> {
    fn text(&self) -> Cow<'_, str> {
        match self {
            Cell::Text(t) => (*t).into(),
            Cell::Value(v) => cell(v).into(),
        }
    }
}

/// Neutralise control characters: a hostile log line must not be able to drive the terminal.
pub fn printable(s: &str) -> String {
    s.chars().map(|c| if c == '\t' { ' ' } else if c.is_control() { '\u{fffd}' } else { c }).collect()
}

pub fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodings() {
        let t = Table {
            columns: vec!["a".into(), "b".into()],
            rows: vec![vec!["=cmd|' /C calc'!A0".into(), Value::Null], vec!["-5".into(), "x,\"y\"\nz".into()]],
            truncated: false,
        };
        let run = |f, safe| String::from_utf8(Encoder::table(f, safe, &t).unwrap()).unwrap();
        assert_eq!(run(Format::Csv, false), "a,b\n=cmd|' /C calc'!A0,\n-5,\"x,\"\"y\"\"\nz\"\n");
        assert!(run(Format::Csv, true).contains("\n'=cmd") && run(Format::Csv, true).contains("\n-5,"));
        assert_eq!(run(Format::Json, false), "{\"a\":\"=cmd|' /C calc'!A0\"}\n{\"a\":\"-5\",\"b\":\"x,\\\"y\\\"\\nz\"}\n");
    }
}
