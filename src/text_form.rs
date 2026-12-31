//! The plain-text form of a composed message. Tables keep their rows and columns, so that they can be read without HTML.

use crate::html::{after_tag, attribute, tags};

/// Up to this width the columns stand below each other.
const WIDTH: usize = 76;
/// Rows that a cell can span, as in every browser, and the columns up to which spans keep their places. Bounds the work for a
/// hostile table.
const ROWS: usize = 65_534;
const COLUMNS: usize = 64;
/// Characters of a picture's alternative text.
const ALTERNATIVE: usize = 500;

/// The text of HTML that was cleaned (`drafts::clean_html`), where < and > in the text are written as entities.
pub fn text(html: &str) -> String {
    let named = tags(html, "img", |tag| picture(tag).unwrap_or_else(|| " [Picture] ".into()));
    let html = named.as_str();
    let mut out = String::new();
    // A table inside of which no other one starts is written as rows. What is around it, such as the tables that lay out a
    // quoted message, is read as text.
    let (mut done, mut start, mut at) = (0, None, 0);
    while let Some(found) = html[at..].find('<').map(|n| at + n) {
        let tag = &html[found..];
        if opens(tag, "<table") { start = Some(found) }
        else if tag.starts_with("</table>") && let Some(from) = start.take() {
            around(&mut out, &html[done..from]);
            if !out.is_empty() && !out.ends_with('\n') { out.push('\n') }
            table(&mut out, &html[from..found]);
            done = found + "</table>".len();
        }
        at = found + 1;
    }
    around(&mut out, &html[done..]);
    out
}

/// What stands for a picture in text, as HTML. None if it has no alternative text.
pub fn picture(tag: &str) -> Option<String> {
    let alt = mail_parser::html_to_text(&attribute(tag, "alt")?.replace('<', "&lt;").replace('>', "&gt;"));
    let alt: String = alt.split_whitespace().collect::<Vec<_>>().join(" ").chars().filter(|c| !c.is_control()).take(ALTERNATIVE).collect();
    (!alt.is_empty()).then(|| format!(" [Picture: {}] ", alt.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")))
}

fn opens(tag: &str, name: &str) -> bool { tag.strip_prefix(name).is_some_and(|rest| rest.starts_with(['>', ' '])) }

fn around(out: &mut String, html: &str) {
    let ended = html.contains("</td>") || html.contains("</th>");
    let text = if ended { mail_parser::html_to_text(&html.replace("</td>", "<br>").replace("</th>", "<br>")) } else { mail_parser::html_to_text(html) };
    out.push_str(&text);
}

fn span(tag: &str, name: &str, most: usize) -> usize {
    tag.split_once(name).and_then(|(_, rest)| rest.split('"').next()).and_then(|n| n.parse().ok()).unwrap_or(1).clamp(1, most.max(1))
}

fn table(out: &mut String, html: &str) {
    // The caption, and whatever else stands before the first row.
    let inner = &html[after_tag(html)..];
    let before = mail_parser::html_to_text(&inner[..inner.find("<tr").unwrap_or(inner.len())]);
    if !before.trim().is_empty() { out.push_str(before.trim()); out.push('\n') }
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut heading = false;
    // For each column, how many more rows a cell from above takes.
    let mut taken: Vec<usize> = Vec::new();
    for (index, row) in html.split("<tr").skip(1).enumerate() {
        let mut cells: Vec<String> = Vec::new();
        let mut skip = |cells: &mut Vec<String>| while let Some(rows) = taken.get_mut(cells.len()).filter(|n| **n > 0) { *rows -= 1; cells.push(String::new()) };
        let mut rest = row;
        let (mut heads, mut found, mut below) = (0, 0, Vec::new());
        while let Some(at) = rest.match_indices("<t").map(|(at, _)| at).find(|at| opens(&rest[*at..], "<td") || opens(&rest[*at..], "<th")) {
            let cell = &rest[at..];
            found += 1;
            if cell.starts_with("<th") { heads += 1 }
            let (tag, inner) = cell.split_at(after_tag(cell));
            let end = inner.match_indices("</t").map(|(at, _)| at).find(|at| inner[*at..].starts_with("</td>") || inner[*at..].starts_with("</th>"))
                .unwrap_or(inner.len());
            skip(&mut cells);
            let wide = span(tag, " colspan=\"", COLUMNS.saturating_sub(cells.len()));
            let high = if cells.len() < COLUMNS { span(tag, " rowspan=\"", ROWS) } else { 1 };
            for n in 0..wide { if high > 1 { below.push((cells.len() + n, high - 1)) } }
            cells.push(mail_parser::html_to_text(&inner[..end]).split_whitespace().collect::<Vec<_>>().join(" "));
            cells.extend(std::iter::repeat_n(String::new(), wide - 1));
            rest = &inner[end..];
        }
        skip(&mut cells);
        for (column, rows) in below {
            if taken.len() <= column { taken.resize(column + 1, 0) }
            taken[column] = rows;
        }
        if index == 0 { heading = heads > 0 && heads == found }
        while cells.last().is_some_and(String::is_empty) { cells.pop(); }
        cells.shrink_to_fit();
        rows.push(cells);
    }
    heading &= rows.first().is_some_and(|row| !row.is_empty());
    let columns = rows.iter().map(Vec::len).max().unwrap_or(0);
    // Once through the cells that exist: rows times columns could be far more.
    let mut widths = vec![0; columns];
    for row in &rows { for (width, cell) in widths.iter_mut().zip(row) { *width = cell.chars().count().max(*width) } }
    let aligned = widths.iter().sum::<usize>() + 3 * columns.saturating_sub(1) <= WIDTH;
    for (index, row) in rows.iter().enumerate().filter(|(_, row)| !row.is_empty()) {
        let line: Vec<String> = row.iter().zip(&widths).map(|(cell, width)| if aligned { format!("{cell:width$}") } else { cell.clone() }).collect();
        out.push_str(line.join(" | ").trim_end());
        out.push('\n');
        if index == 0 && heading && aligned && columns > 1 {
            out.push_str(&widths.iter().map(|width| "-".repeat(*width)).collect::<Vec<_>>().join("-|-"));
            out.push('\n');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::text;

    #[test]
    fn a_table_keeps_its_rows_and_columns() {
        let html = "<p>Costs:</p><table style=\"border-collapse:collapse\"><tbody><tr><th scope=\"col\" style=\"a\">Item</th><th scope=\"col\">2026</th></tr>\
            <tr><td>Paper &amp; ink</td><td style=\"text-align:right\">1<br>200</td></tr><tr><td></td><td></td></tr></tbody></table><p>Regards</p>";
        assert_eq!(text(html), "Costs:\nItem        | 2026\n------------|------\nPaper & ink | 1 200\nRegards\n");
        assert_eq!(text("<p>a</p><table><caption>Costs &amp; more</caption><colgroup><col></colgroup><tbody><tr><td>1</td><td>2</td></tr></tbody></table>"), "a\nCosts & more\n1 | 2\n");
        assert_eq!(text("<p>No table</p>"), mail_parser::html_to_text("<p>No table</p>"));
    }

    #[test]
    fn merged_cells_leave_the_others_in_their_columns() {
        let html = "<table><tbody><tr><td rowspan=\"2\">North</td><td>a</td><td>1</td></tr><tr><td>b</td><td>2</td></tr>\
            <tr><td colspan=\"2\">Sum</td><td>3</td></tr></tbody></table>";
        assert_eq!(text(html), "North | a | 1\n      | b | 2\nSum   |   | 3\n");
    }

    #[test]
    fn a_cell_merged_over_many_rows_keeps_the_values_beside_it_in_their_column() {
        let rows: String = (2..=3000).map(|n| format!("<tr><td>v{n}</td></tr>")).collect();
        let out = text(&format!("<table><tbody><tr><td rowspan=\"3000\">M</td><td>v1</td></tr>{rows}</tbody></table>"));
        assert!(out.starts_with("M | v1\n  | v2\n") && out.ends_with("  | v3000\n") && out.lines().all(|line| line[1..].starts_with(" | v")));
    }

    #[test]
    fn a_wide_table_and_one_that_lays_out_a_message_can_be_read() {
        let long = "word ".repeat(20);
        assert_eq!(text(&format!("<table><tbody><tr><td>{long}</td><td>x</td></tr></tbody></table>")), format!("{} | x\n", long.trim()));
        let nested = "<table><tbody><tr><td>Left</td><td><table><tbody><tr><td title=\"a>b\">1</td><td>2</td></tr></tbody></table></td><td>Right</td></tr></tbody></table>";
        assert_eq!(text(nested), "Left\n1 | 2\n\nRight\n");
    }

    #[test]
    fn a_picture_is_named_by_its_alternative_text() {
        assert_eq!(text("<p>See<img alt=\"Sales > 5 &amp; \n up\" src=\"cid:a@b\">here</p>").trim(), "See [Picture: Sales > 5 & up] here");
        assert_eq!(text("<p><img src=\"cid:a@b\"></p>").trim(), "[Picture]");
        assert_eq!(text("<table><tbody><tr><td>A</td><td><img title=\"x>\" alt=\"&lt;/td&gt;\"></td></tr></tbody></table>"), "A | [Picture: </td>]\n");
        assert!(text(&format!("<img alt=\"{}\">", "é".repeat(5000))).chars().count() < 520);
    }

    #[test]
    fn a_hostile_table_takes_little_time_and_memory() {
        let started = std::time::Instant::now();
        let spans = "<td colspan=\"4000000000\" rowspan=\"4000000000\">x</td>";
        for html in [format!("<table><tbody><tr>{}</tr>{}</tbody></table>", spans.repeat(20_000), "<tr><td>y</td></tr>".repeat(20_000)),
            format!("<table><tbody>{}</tbody></table>", format!("<tr>{spans}</tr>").repeat(25_000)), "<table>".repeat(200_000), "<table><tr><td".repeat(100_000),
            format!("<table><tbody><tr>{}</tr></tbody></table>", "<td>a</td>".repeat(50_000)), "</table><td>".repeat(100_000),
            format!("<table><tbody><tr>{}</tr>{}</tbody></table>", "<td>a</td>".repeat(50_000), "<tr></tr>".repeat(50_000))] {
            assert!(text(&html).len() < 32 * 1024 * 1024);
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(20), "{:?}", started.elapsed());
    }
}
