use ahash::AHashMap;
use memchr::{memchr, memchr_iter};
use memmap2::Mmap;
use rayon::prelude::*;
use serde::Serialize;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use clap::Parser;

//this is where the arguments are defined
#[derive(Parser, Debug)]
#[command(name = "syslog_parser")]
struct Cli {
    //source log file
    input_file: PathBuf,

    //destination for all the outputs
    #[arg(default_value = ".")]
    output_dir: PathBuf,

    //argument for selecting a field to summarize
    #[arg(long)]
    values_for: Option<String>,

    //argument for grouping fields for summarization
    #[arg(long, num_args = 1..)]
    group_by: Vec<String>,

    //argument for filtering logs
    #[arg(long, num_args = 1..)]
    filter: Vec<String>,

    //argument for selecting which fields to return
    #[arg(long, num_args = 1..)]
    return_fields: Vec<String>,
}

//struct for summarization entries
#[derive(Serialize)]
struct CountRow {
    field: String,
    count: u64,
}

//struct for parsing the filter so that we can apply it
#[derive(Clone, Debug)]
struct Filter {
    key: Vec<u8>,
    value: Vec<u8>,
    has_wildcard: bool,
}

//used to check if a character is in [a-zA-Z], which is the only valid set of characters for field names in the sonicwall firewall syslogs
#[inline(always)]
fn is_alpha(b: u8) -> bool {
    b.is_ascii_alphabetic()
}

//finds the value associated with a given field
fn parse_value_at(data: &[u8], value_start: usize) -> Option<&[u8]> {
    //if the index provided for our start is higher than the length of the log we're looking at, just return a None
    //this literally shouldn't happen but just in case...
    if value_start >= data.len() {
        return None;
    }

    //field/value pairs are space-delimited, meaning if a value has spaces, it'll be wrapped in quotes
    if data[value_start] == b'"' || data[value_start] == b'\'' {
        let quote = data[value_start];
        let quoted_start = value_start + 1;
        //also tries to handle weird instances that shouldn't happen but would cause a panic
        if quoted_start >= data.len() {
            return None;
        }

        //iterate through the line until the next quote
        let mut end = quoted_start;
        while end < data.len() && data[end] != quote {
            end += 1;
        }

        //return all the bytes between the quotes
        Some(&data[quoted_start..end])
    } else {
        //no quotes, so we just look for the next space
        let mut end = value_start;
        while end < data.len() && data[end] != b' ' && data[end] != b'\n' && data[end] != b'\r' {
            end += 1;
        }

        Some(&data[value_start..end])
    }
}

//converts the arguments for the filter into key/value pairs and checks for wildcards
fn parse_filter_arg(arg: &str) -> Result<Filter, Box<dyn std::error::Error>> {
    //find the equals
    //this doesn't inherently mean that the syslog format has to be field=value, that's just how we're parsing it here
    let Some(eq) = arg.find('=') else {
        return Err(format!("invalid filter, expected key=value: {arg}").into());
    };

    //everything up to the equals
    let key = arg.as_bytes()[..=eq].to_vec();
    //everything after the equals
    let value = arg.as_bytes()[eq + 1..].to_vec();

    if key.is_empty() || value.is_empty() {
        return Err(format!("invalid filter, expected key=value: {arg}").into());
    }

    //we check for wildcard because processing with wildcards is longer than exact matches, so if there isn't a wildcard we can do the faster method
    let has_wildcard = value.contains(&b'*');

    Ok(Filter {
        key,
        value,
        has_wildcard,
    })
}

//handles matching lines against patterns with wildcards
fn wildcard_match(pattern: &[u8], text: &[u8]) -> bool {
    let mut p = 0usize;
    let mut t = 0usize;
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;

    //looping through each character of the line
    while t < text.len() {
        if p < pattern.len() && pattern[p] == text[t] {
            //character matches pattern
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            //we're at the wildcard, so we flag that
            star_idx = Some(p);
            match_idx = t;
            p += 1;
        } else if let Some(star) = star_idx {
            //we're currently iterating through the wildcard match
            p = star + 1;
            match_idx += 1;
            t = match_idx;
        } else {
            //we've reached the end without a match
            return false;
        }
    }

    //advance our pattern if we're at a wildcard at the end of the pattern
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }

    //if p == pattern.len(), then, we've matched every character in the pattern sequentially with something in the line, otherwise we didn't find a match
    p == pattern.len()
}

//compare the line against the provided filters
fn line_matches_filters(line: &[u8], filters: &[Filter]) -> bool {
    //if no filters, then it's good
    if filters.is_empty() {
        return true;
    }

    let mut matched = vec![false; filters.len()];

    //iterate through each equals sign in the line
    for eq in memchr_iter(b'=', line) {
        if eq == 0 {
            continue;
        }

        //work backwards to get the index of the field name
        let mut start = eq;
        while start > 0 && is_alpha(line[start - 1]) {
            start -= 1;
        }

        if start == eq {
            continue;
        }

        let key = &line[start..=eq];
        //get the value for the current field
        let Some(value) = parse_value_at(line, eq + 1) else {
            continue;
        };

        //check to see if any of the filters match our current field/value pair
        for (idx, filter) in filters.iter().enumerate() {
            if !matched[idx] && key == filter.key.as_slice() {
                //make sure we only use wildcard logic if there's actually a wildcard
                let is_match = if filter.has_wildcard {
                    wildcard_match(&filter.value, value)
                } else {
                    value == filter.value.as_slice()
                };

                if is_match {
                    matched[idx] = true;
                }
            }
        }
    }

    //as long as every filter has a match, then we're good
    matched.into_iter().all(|m| m)
}

//grab all lines that match the provided filters
fn extract_filtered_lines(data: &[u8], filters: &[Filter]) -> Vec<Vec<u8>> {
    let mut lines = Vec::new();

    //split the lines on a newline
    for raw_line in data.split(|&b| b == b'\n') {
        //clear out a carriage return if it's there
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }

        if line_matches_filters(line, filters) {
            lines.push(line.to_vec());
        }
    }

    lines
}

//grab the selected fields from the line
fn parse_selected_fields_from_line<'a>(
    line: &'a [u8],
    targets: &[Vec<u8>],
) -> Vec<Option<&'a [u8]>> {
    let mut found = vec![None; targets.len()];

    //iterate over all the equals signs
    for eq in memchr_iter(b'=', line) {
        if eq == 0 {
            continue;
        }

        //find the start of the field name
        let mut start = eq;
        while start > 0 && is_alpha(line[start - 1]) {
            start -= 1;
        }

        if start == eq {
            continue;
        }

        let key = &line[start..=eq];

        //check to see if this field is one of the ones we're looking for
        for (idx, target) in targets.iter().enumerate() {
            if found[idx].is_some() || key != target.as_slice() {
                continue;
            }

            //properly handle the field/value pair data
            if let Some(value) = parse_value_at(line, eq + 1) {
                found[idx] = Some(value);
            }
        }
    }

    found
}

//pull the returned fields out of the lines
fn extract_filtered_rows(
    data: &[u8],
    filters: &[Filter],
    return_fields: &[Vec<u8>],
) -> Vec<Vec<Vec<u8>>> {
    let mut rows = Vec::new();

    //split lines on newline
    for raw_line in data.split(|&b| b == b'\n') {
        //get rid of carriage returns, if they exist
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() || !line_matches_filters(line, filters) {
            continue;
        }

        //package up the data from the fields
        let selected = parse_selected_fields_from_line(line, return_fields);
        let row = selected
            .into_iter()
            .map(|opt| opt.unwrap_or(b"").to_vec())
            .collect::<Vec<_>>();

        rows.push(row);
    }

    rows
}

//find all the fields
fn scan_fields(data: &[u8], filters: &[Filter]) -> AHashMap<Vec<u8>, u64> {
    //store our findings as a hash map, mapping the field name to the number of instances of the field
    let mut fields: AHashMap<Vec<u8>, u64> = AHashMap::new();

    //split lines on newline
    for raw_line in data.split(|&b| b == b'\n') {
        //get rid of carriage returns, if they exist
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() || !line_matches_filters(line, filters) {
            continue;
        }

        //iterate through all the equals signs
        for eq in memchr_iter(b'=', line) {
            if eq == 0 {
                continue;
            }

            //work backwards to find the full name of the field
            let mut start = eq;
            while start > 0 && is_alpha(line[start - 1]) {
                start -= 1;
            }

            if start == eq {
                continue;
            }

            let key = &line[start..=eq];

            //increment the count if it exists, or create a new entry if it doesn't
            if let Some(count) = fields.get_mut(key) {
                *count += 1;
            } else {
                fields.insert(key.to_vec(), 1);
            }
        }
    }

    fields
}

//find all the values for a given field
fn scan_values_for_field(data: &[u8], target: &[u8], filters: &[Filter]) -> AHashMap<Vec<u8>, u64> {
    let mut values: AHashMap<Vec<u8>, u64> = AHashMap::new();

    for raw_line in data.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() || !line_matches_filters(line, filters) {
            continue;
        }

        for eq in memchr_iter(b'=', line) {
            if eq == 0 {
                continue;
            }

            let mut start = eq;
            while start > 0 && is_alpha(line[start - 1]) {
                start -= 1;
            }

            if start == eq {
                continue;
            }

            let key = &line[start..=eq];
            if key != target {
                continue;
            }

            let Some(value) = parse_value_at(line, eq + 1) else {
                continue;
            };

            if value.is_empty() {
                continue;
            }

            if let Some(count) = values.get_mut(value) {
                *count += 1;
            } else {
                values.insert(value.to_vec(), 1);
            }
        }
    }

    values
}

//find all combinations of values for given fields
fn scan_grouped_values_for_fields(
    data: &[u8],
    targets: &[Vec<u8>],
    filters: &[Filter],
) -> AHashMap<Vec<u8>, u64> {
    let mut groups: AHashMap<Vec<u8>, u64> = AHashMap::new();

    for raw_line in data.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() || !line_matches_filters(line, filters) {
            continue;
        }

        let mut found: Vec<Option<&[u8]>> = vec![None; targets.len()];

        for eq in memchr_iter(b'=', line) {
            if eq == 0 {
                continue;
            }

            let mut start = eq;
            while start > 0 && is_alpha(line[start - 1]) {
                start -= 1;
            }

            if start == eq {
                continue;
            }

            let key = &line[start..=eq];

            for (idx, target) in targets.iter().enumerate() {
                if found[idx].is_some() || key != target.as_slice() {
                    continue;
                }

                if let Some(value) = parse_value_at(line, eq + 1) {
                    if !value.is_empty() {
                        found[idx] = Some(value);
                    }
                }
            }
        }

        if found.iter().all(|v| v.is_some()) {
            let mut combined = Vec::new();

            for (idx, value) in found.into_iter().enumerate() {
                if idx > 0 {
                    combined.extend_from_slice(b" | ");
                }

                combined.extend_from_slice(&targets[idx]);
                combined.extend_from_slice(value.unwrap());
            }

            if let Some(count) = groups.get_mut(combined.as_slice()) {
                *count += 1;
            } else {
                groups.insert(combined, 1);
            }
        }
    }

    groups
}

//split data for multi-threading
fn chunk_ranges(data: &[u8], chunks: usize) -> Vec<(usize, usize)> {
    if data.is_empty() || chunks == 0 {
        return Vec::new();
    }

    let len = data.len();
    let chunk_size = len.div_ceil(chunks);
    let mut ranges: Vec<(usize, usize)> = Vec::with_capacity(chunks);

    let mut start = 0usize;
    while start < len {
        let mut end = (start + chunk_size).min(len);

        if end < len {
            if let Some(rel) = memchr(b'\n', &data[end..]) {
                end += rel + 1;
            } else {
                end = len;
            }
        }

        if start < end {
            ranges.push((start, end));
        }

        start = end;
    }

    ranges
}

//take outputs from threads and combine results
fn merge_maps(
    mut left: AHashMap<Vec<u8>, u64>,
    right: AHashMap<Vec<u8>, u64>,
) -> AHashMap<Vec<u8>, u64> {
    for (key, value) in right {
        if let Some(count) = left.get_mut(key.as_slice()) {
            *count += value;
        } else {
            left.insert(key, value);
        }
    }

    left
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    let path = cli.input_file;
    let outdir = cli.output_dir;
    let values_for = cli.values_for.clone().map(|s| s.into_bytes());
    let field_name = cli.values_for.clone();
    let group_by: Vec<Vec<u8>> = cli.group_by.into_iter().map(|s| s.into_bytes()).collect();
    let return_fields: Vec<Vec<u8>> = cli.return_fields.into_iter().map(|s| s.into_bytes()).collect();

    let filters: Vec<Filter> = cli
        .filter
        .iter()
        .map(|s| parse_filter_arg(s))
        .collect::<Result<_, _>>()?;

    if !path.is_file() {
        eprintln!("invalid file");
        std::process::exit(1);
    }

    //if the output directory doesn't exist, make it
    std::fs::create_dir_all(&outdir)?;

    let file = File::open(&path)?;
    //we're doing some sorta direct memory stuff for the sake of speed
    let mmap = unsafe { Mmap::map(&file)? };

    //figure out how many threads are available on the system
    let threads = rayon::current_num_threads().max(1);
    let ranges = chunk_ranges(&mmap, threads);

    //if we have filters and return fields, then we need to 
    if !filters.is_empty() && !return_fields.is_empty() {
        print!("processing filters and returning fields... ");
        //print lets us print without a newline, but it doesn't automatically flush stdout so we need to manually do it
        std::io::stdout().flush().unwrap();

        //into_par_iter() lets us send each chunk to its own thread
        let rows = ranges
            .into_par_iter()
            .map(|(start, end)| extract_filtered_rows(&mmap[start..end], &filters, &return_fields))
            .reduce(Vec::new, |mut left, mut right| {
                left.append(&mut right);
                left
            });

        //builds the string for the naming of the output file
        let filter_slug = filters
            .iter()
            .map(|f| {
                let key = String::from_utf8_lossy(&f.key);
                let value = String::from_utf8_lossy(&f.value);
                format!("{key}{value}")
                    .chars()
                    .map(|c| match c {
                        'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' => c,
                        '=' => '-',
                        ' ' => '_',
                        _ => '_',
                    })
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("--");

        //builds the string for the naming of the output file
        let return_slug = return_fields
            .iter()
            .map(|f| String::from_utf8_lossy(f).replace('=', ""))
            .collect::<Vec<_>>()
            .join("-");

        //set the output string
        let output_path = outdir.join(format!(
            "filtered-{filter_slug}-fields-{return_slug}.csv"
        ));
        let out = File::create(output_path)?;
        let mut wtr = csv::Writer::from_writer(BufWriter::new(out));

        //set the fields as our headers
        let headers = return_fields
            .iter()
            .map(|f| String::from_utf8_lossy(f).trim_end_matches('=').to_string())
            .collect::<Vec<_>>();
        //write the headers to the file
        wtr.write_record(&headers)?;

        //write the found values to each row
        for row in rows {
            let record = row
                .iter()
                .map(|v| String::from_utf8_lossy(v).into_owned())
                .collect::<Vec<_>>();
            wtr.write_record(&record)?;
        }

        wtr.flush()?;
        //ansi escapes to write green text without adding another package
        println!("\x1b[92mdone\x1b[0m");
        return Ok(());
    }

    //if only filters is set, then we're doing the log filtering
    if !filters.is_empty() && values_for.is_none() && group_by.is_empty() {
        print!("filtering logs... ");
        std::io::stdout().flush().unwrap();
        //multithread the chunks
        let matched_lines = ranges
            .into_par_iter()
            .map(|(start, end)| extract_filtered_lines(&mmap[start..end], &filters))
            .reduce(Vec::new, |mut left, mut right| {
                left.append(&mut right);
                left
            });

        //figure out the name string for the output file
        let joined = filters
            .iter()
            .map(|f| {
                let key = String::from_utf8_lossy(&f.key);
                let value = String::from_utf8_lossy(&f.value);
                format!("{key}{value}")
                    .chars()
                    .map(|c| match c {
                        'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' => c,
                        '=' => '-',
                        ' ' => '_',
                        _ => '_',
                    })
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("--");

        let output_path = outdir.join(format!("filteredlogs-{joined}.log"));
        let out = File::create(output_path)?;
        let mut writer = BufWriter::new(out);

        //write the filtered logs to the new file
        use std::io::Write;
        for line in matched_lines {
            writer.write_all(&line)?;
            writer.write_all(b"\n")?;
        }
        writer.flush()?;
        println!("\x1b[92mdone\x1b[0m");
        return Ok(());
    }

    //the rest of the capabilities are summarizing, so we can reuse this variable
    let counts = if !group_by.is_empty() {
        //grouped fields
        print!("processing groupings... ");
        std::io::stdout().flush().unwrap();
        ranges
            .into_par_iter()
            .map(|(start, end)| scan_grouped_values_for_fields(&mmap[start..end], &group_by, &filters))
            .reduce(AHashMap::new, merge_maps)
    } else if let Some(target) = values_for.as_deref() {
        //single field
        print!("processing values... ");
        std::io::stdout().flush().unwrap();
        ranges
            .into_par_iter()
            .map(|(start, end)| scan_values_for_field(&mmap[start..end], target, &filters))
            .reduce(AHashMap::new, merge_maps)
    } else {
        //get the fields
        print!("processing field names... ");
        std::io::stdout().flush().unwrap();
        ranges
            .into_par_iter()
            .map(|(start, end)| scan_fields(&mmap[start..end], &filters))
            .reduce(AHashMap::new, merge_maps)
    };

    let mut rows: Vec<_> = counts.into_iter().collect();
    rows.sort_unstable_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    //build the name string for the output file
    fn slugify_for_filename(s: &str) -> String {
        s.chars()
            .map(|c| match c {
                'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' => c,
                '=' => '-',
                ' ' => '_',
                _ => '_',
            })
            .collect()
    }

    let output_name = if !group_by.is_empty() {
        let joined = group_by
            .iter()
            .map(|g| slugify_for_filename(&String::from_utf8_lossy(g)))
            .collect::<Vec<_>>()
            .join("-");
        if filters.is_empty() {
            format!("groupdump-{joined}.csv")
        } else {
            format!("groupdump-{joined}-filtered.csv")
        }
    } else if values_for.is_some() {
        let base = slugify_for_filename(&field_name.unwrap_or_default());
        if filters.is_empty() {
            format!("valuedump-{base}.csv")
        } else {
            format!("valuedump-{base}-filtered.csv")
        }
    } else if !filters.is_empty() {
        let joined = filters
            .iter()
            .map(|f| {
                let key = String::from_utf8_lossy(&f.key);
                let value = String::from_utf8_lossy(&f.value);
                slugify_for_filename(&format!("{key}{value}"))
            })
            .collect::<Vec<_>>()
            .join("--");
        format!("filtered-{joined}.csv")
    } else {
        "fielddump.csv".to_string()
    };

    let output_path = outdir.join(output_name);
    let out = File::create(output_path)?;
    let mut wtr = csv::Writer::from_writer(BufWriter::new(out));

    for (field, count) in rows {
        let field = String::from_utf8_lossy(&field).into_owned();
        wtr.serialize(CountRow { field, count })?;
    }
    println!("\x1b[92mdone\x1b[0m");
    wtr.flush()?;
    Ok(())
}