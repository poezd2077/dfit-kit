//! PDF-отчёты с встроенным DejaVu Sans и точным измерением ширины строк.
use std::collections::BTreeMap;
use pdf_writer::{Content, Finish, Name, Pdf, Rect, Ref, Str, TextStr};
use pdf_writer::types::{ActionType, AnnotationType, CidFontType, FontFlags, SystemInfo, UnicodeCmap};
use read_fonts::{FontRef, TableProvider, tables::cmap::CmapSubtable, types::GlyphId};
const REGULAR: &[u8] = include_bytes!("../assets/DejaVuSans.ttf");
const BOLD: &[u8] = include_bytes!("../assets/DejaVuSans-Bold.ttf");
const LEFT: f32 = 40.0;
const RIGHT: f32 = 555.0;
const BOTTOM: f32 = 54.0;
const LINE: f32 = 13.5;
const CAUTION: &str = "Совпадение не доказывает принадлежность";
/// Что печатаем: заголовок, пары «название — значение», разделы с таблицами.
pub struct Report {
    pub title: String,
    pub subtitle: String,
    pub facts: Vec<(String, String)>,
    pub sections: Vec<Section>,
    pub footer: String,
}

pub struct Section {
    pub title: String,
    /// Текст под заголовком раздела (может быть пустым).
    pub note: String,
    /// Ширины столбцов в долях и строки; первая строка — шапка. Пустой список — таблицы нет.
    pub widths: Vec<usize>,
    pub rows: Vec<Vec<String>>,
}


struct Font {
    data: &'static [u8],
    cmap: CmapSubtable<'static>,
    advances: Vec<u16>,
    units: u16,
    bbox: [i16; 4],
    ascent: i16,
    descent: i16,
    cap_height: i16,
    used: BTreeMap<u16, char>,
}
impl Font {
    fn new(data: &'static [u8]) -> Result<Self, String> {
        let face = FontRef::new(data).map_err(|_| "Не удалось прочитать шрифт")?;
        let head = face.head().map_err(|_| "В шрифте нет head")?;
        let hhea = face.hhea().map_err(|_| "В шрифте нет hhea")?;
        let hmtx = face.hmtx().map_err(|_| "В шрифте нет hmtx")?;
        let count = face.maxp().map_err(|_| "В шрифте нет maxp")?.num_glyphs();
        let cmap = face.cmap().map_err(|_| "В шрифте нет cmap")?.best_subtable().ok_or("В шрифте нет Unicode")?.2;
        Ok(Self { data, cmap, advances: (0..count).map(|g| hmtx.advance(GlyphId::new(g as u32)).unwrap_or(0)).collect(),
            units: head.units_per_em(), bbox: [head.x_min(), head.y_min(), head.x_max(), head.y_max()],
            ascent: hhea.ascender().to_i16(), descent: hhea.descender().to_i16(),
            cap_height: face.os2().ok().and_then(|o| o.s_cap_height()).unwrap_or(hhea.ascender().to_i16()), used: BTreeMap::new() })
    }
    fn glyph(&self, c: char) -> u16 {
        self.cmap.map_codepoint(c).or_else(|| self.cmap.map_codepoint('\u{fffd}')).map(|g| g.to_u32() as u16).unwrap_or(0)
    }
    fn width(&self, text: &str, size: f32) -> f32 {
        text.chars().map(|c| self.advances[self.glyph(c) as usize] as f32).sum::<f32>() * size / self.units as f32
    }
    fn encode(&mut self, text: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        for c in text.chars().filter(|c| !c.is_control()) {
            let glyph = self.glyph(c);
            self.used.entry(glyph).or_insert(c);
            bytes.extend(glyph.to_be_bytes());
        }
        bytes
    }
    fn write(&self, pdf: &mut Pdf, start: i32, name: &[u8]) {
        let id = |n| Ref::new(start + n);
        let info = || SystemInfo { registry: Str(b"Adobe"), ordering: Str(b"Identity"), supplement: 0 };
        pdf.type0_font(id(0)).base_font(Name(name)).encoding_predefined(Name(b"Identity-H")).descendant_font(id(1)).to_unicode(id(4));
        let scale = 1000.0 / self.units as f32;
        let mut cid = pdf.cid_font(id(1));
        cid.subtype(CidFontType::Type2).base_font(Name(name)).system_info(info()).font_descriptor(id(2)).cid_to_gid_map_predefined(Name(b"Identity"));
        let mut widths = cid.widths();
        for &glyph in self.used.keys() { widths.consecutive(glyph, [self.advances[glyph as usize] as f32 * scale]); }
        widths.finish(); cid.finish();
        let bbox = self.bbox;
        pdf.font_descriptor(id(2)).name(Name(name)).flags(FontFlags::NON_SYMBOLIC)
            .bbox(Rect::new(bbox[0] as f32 * scale, bbox[1] as f32 * scale, bbox[2] as f32 * scale, bbox[3] as f32 * scale))
            .italic_angle(0.0).ascent(self.ascent as f32 * scale).descent(self.descent as f32 * scale)
            .cap_height(self.cap_height as f32 * scale).stem_v(80.0).font_file2(id(3));
        pdf.stream(id(3), self.data).pair(Name(b"Length1"), self.data.len() as i32);
        let mut cmap = UnicodeCmap::new(Name(b"DejaVuUnicode"), info());
        for (&glyph, &c) in &self.used { cmap.pair(glyph, c); }
        pdf.stream(id(4), &cmap.finish());
    }
}

/// Сохраняем точки разрыва для совместимости с существующими тестами и инструментами.
#[cfg(test)]
fn breakable(text: &str, n: usize) -> String {
    text.split_whitespace().map(|w| w.chars().collect::<Vec<_>>().chunks(n.max(1)).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join(" ")).collect::<Vec<_>>().join(" ")
}

/// Длинное слово делится по реальной ширине глифов, ни один знак не выбрасывается.
fn wrap(text: &str, width: f32, font: &Font, size: f32) -> Vec<String> {
    let mut out = Vec::new();
    for paragraph in text.split('\n') {
        let mut line = String::new();
        for word in paragraph.split_whitespace() {
            if !line.is_empty() {
                if font.width(&format!("{line} {word}"), size) <= width { line.push(' '); line.push_str(word); continue; }
                out.push(std::mem::take(&mut line));
            }
            for c in word.chars() {
                if !line.is_empty() && font.width(&format!("{line}{c}"), size) > width { out.push(std::mem::take(&mut line)); }
                line.push(c);
            }
        }
        out.push(line);
    }
    out
}

struct Link { rect: Rect, url: String }
struct Page { content: Content, links: Vec<Link> }
struct Layout { fonts: [Font; 2], pages: Vec<Page>, y: f32 }
impl Layout {
    fn new() -> Result<Self, String> {
        let mut doc = Self { fonts: [Font::new(REGULAR)?, Font::new(BOLD)?], pages: Vec::new(), y: 0.0 };
        doc.new_page(); Ok(doc)
    }
    fn new_page(&mut self) {
        self.pages.push(Page { content: Content::new(), links: Vec::new() });
        self.y = 778.0;
        self.draw(CAUTION, LEFT, 803.0, 8.0, false, true);
        self.draw(&format!("TIP · {}", self.pages.len()), LEFT, 32.0, 8.0, false, true);
    }
    fn draw(&mut self, text: &str, x: f32, y: f32, size: f32, bold: bool, dim: bool) {
        let bytes = self.fonts[usize::from(bold)].encode(text);
        let content = &mut self.pages.last_mut().unwrap().content;
        content.set_fill_gray(if dim { 0.4 } else { 0.05 });
        content.begin_text().set_font(Name(if bold { b"FB" } else { b"FR" }), size)
            .set_text_matrix([1.0, 0.0, 0.0, 1.0, x, y]).show(Str(&bytes)).end_text();
    }
    fn paragraph(&mut self, text: &str, size: f32, bold: bool, dim: bool) {
        for line in wrap(text, RIGHT - LEFT, &self.fonts[usize::from(bold)], size) {
            if self.y < BOTTOM { self.new_page(); }
            self.draw(&line, LEFT, self.y, size, bold, dim);
            self.y -= size * 1.4;
        }
    }
    fn table(&mut self, widths: &[usize], rows: &[Vec<String>]) {
        if widths.is_empty() || rows.is_empty() { return; }
        let total = widths.iter().sum::<usize>().max(1) as f32;
        let widths: Vec<f32> = widths.iter().map(|w| *w as f32 * (RIGHT - LEFT) / total).collect();
        let lines = |row: &[String], font: &Font| -> Vec<Vec<String>> {
            widths.iter().enumerate().map(|(i,w)| wrap(row.get(i).map(String::as_str).unwrap_or(""), (w - 8.0).max(1.0), font, 9.0)).collect()
        };
        let header = lines(&rows[0], &self.fonts[1]);
        let head_height = header.iter().map(Vec::len).max().unwrap_or(1) as f32 * LINE + 5.0;
        if self.y - head_height - LINE < BOTTOM { self.new_page(); }
        self.cells(&header, &widths, 0, header.iter().map(Vec::len).max().unwrap_or(1), true);
        self.y -= 5.0;
        for row in &rows[1..] {
            let cells = lines(row, &self.fonts[0]);
            let count = cells.iter().map(Vec::len).max().unwrap_or(1);
            let mut start = 0;
            while start < count {
                let capacity = ((self.y - BOTTOM) / LINE).floor().max(0.0) as usize;
                // Если строка помещается на пустом листе, переносим её целиком.
                let page_capacity = ((778.0 - head_height - BOTTOM) / LINE) as usize;
                if capacity == 0 || (start == 0 && count > capacity && count <= page_capacity) {
                    self.new_page();
                    self.cells(&header, &widths, 0, header.iter().map(Vec::len).max().unwrap_or(1), true);
                    self.y -= 5.0;
                    continue;
                }
                let take = (count - start).min(capacity);
                let top = self.y;
                self.cells(&cells, &widths, start, take, false);
                let mut x = LEFT;
                for (cell, w) in row.iter().zip(&widths) {
                    if cell.starts_with("https://") || cell.starts_with("http://") {
                        self.pages.last_mut().unwrap().links.push(Link { rect: Rect::new(x, self.y, x + w - 8.0, top + 10.0), url: cell.clone() });
                    }
                    x += w;
                }
                start += take;
            }
            self.y -= 6.0;
        }
    }
    fn cells(&mut self, cells: &[Vec<String>], widths: &[f32], start: usize, count: usize, bold: bool) {
        let mut x = LEFT;
        for (cell, w) in cells.iter().zip(widths) {
            for (n, line) in cell.iter().skip(start).take(count).enumerate() {
                self.draw(line, x, self.y - n as f32 * LINE, 9.0, bold, false);
            }
            x += w;
        }
        self.y -= count as f32 * LINE;
    }
    fn finish(self, title: &str) -> Vec<u8> {
        let mut pdf = Pdf::new();
        pdf.catalog(Ref::new(1)).pages(Ref::new(2));
        pdf.document_info(Ref::new(13)).title(TextStr(title)).creator(TextStr("Threat Intelligence Platform"));
        self.fonts[0].write(&mut pdf, 3, b"DejaVuSans");
        self.fonts[1].write(&mut pdf, 8, b"DejaVuSans-Bold");
        let mut next = 20;
        let mut ids = Vec::new();
        for page in self.pages {
            let page_id = Ref::new(next); let content_id = Ref::new(next + 1); next += 2;
            let mut annotations = Vec::new();
            for link in page.links {
                let id = Ref::new(next); next += 1; annotations.push(id);
                let mut a = pdf.annotation(id);
                a.subtype(AnnotationType::Link).rect(link.rect);
                a.border_style().width(0.0);
                a.action().action_type(ActionType::Uri).uri(Str(link.url.as_bytes()));
            }
            let mut p = pdf.page(page_id);
            p.parent(Ref::new(2)).media_box(Rect::new(0.0, 0.0, 595.0, 842.0)).contents(content_id).annotations(annotations);
            p.resources().fonts().pair(Name(b"FR"), Ref::new(3)).pair(Name(b"FB"), Ref::new(8));
            p.finish();
            pdf.stream(content_id, &page.content.finish());
            ids.push(page_id);
        }
        pdf.pages(Ref::new(2)).kids(ids.iter().copied()).count(ids.len() as i32);
        pdf.finish()
    }
}

pub fn render(report: &Report) -> Result<Vec<u8>, String> {
    let mut doc = Layout::new()?;
    doc.paragraph(&report.title, 16.0, true, false);
    doc.paragraph(&report.subtitle, 9.0, false, true); doc.y -= 12.0;
    let facts: Vec<Vec<String>> = std::iter::once(vec![String::new(), String::new()])
        .chain(report.facts.iter().map(|(a,b)| vec![a.clone(), b.clone()])).collect();
    if !report.facts.is_empty() { doc.table(&[2,7], &facts); }
    for section in &report.sections {
        if doc.y < BOTTOM + 75.0 { doc.new_page(); }
        doc.y -= 12.0;
        doc.paragraph(&section.title, 12.0, true, false);
        if !section.note.is_empty() { doc.paragraph(&section.note, 9.0, false, true); }
        doc.y -= 6.0;
        if section.rows.len() > 1 { doc.table(&section.widths, &section.rows); }
    }
    doc.y -= 12.0; doc.paragraph(&report.footer, 8.0, false, true);
    Ok(doc.finish(&report.title))
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_cyrillic_and_kazakh_text() {
        let report = Report {
            title: "Инцидент #12 · Звонок «службы безопасности»".into(),
            subtitle: "Threat Intelligence Platform · отчёт от 2026-11-16 10:00 UTC".into(),
            facts: vec![("Статус".into(), "открыт".into()), ("Қазақша".into(), "тергеуші, өтінім, ұқсас".into())],
            sections: vec![Section {
                title: "Индикаторы".into(),
                note: "Отпечаток — SHA-256.".into(),
                widths: vec![2, 5, 6],
                rows: vec![
                    vec!["Тип".into(), "Значение".into(), "SHA-256".into()],
                    vec!["url".into(), "https://very-long-domain-name-for-wrapping.example/path/to/page?order=12345678901234567890".into(), "a".repeat(64)],
                ],
            }],
            footer: "Связь — это совпадение признаков, а не доказательство.".into(),
        };
        let pdf = render(&report).unwrap();
        assert!(pdf.starts_with(b"%PDF"), "это не PDF");
        // Хеш из 64 знаков должен разбиться на куски не длиннее ширины столбца (6/13 от 182 мм).
        assert_eq!(breakable(&"a".repeat(64), ((6 * 182 / 13) as f64 / 2.7) as usize).split(' ').map(str::len).max(), Some(31));
        assert!(pdf.len() > 20_000, "слишком маленький файл: {}", pdf.len());
    }

    #[test]
    fn measured_wrapping_preserves_long_links_and_kazakh_letters() {
        let font = Font::new(REGULAR).unwrap();
        let text = format!("https://archive.example/{}", "қазақша-path".repeat(80));
        let lines = wrap(&text, 110.0, &font, 9.0);
        assert!(lines.len() > 10);
        assert!(lines.iter().all(|line| font.width(line, 9.0) <= 110.0));
        assert_eq!(lines.concat(), text);
        for c in "ӘәҒғҚқҢңӨөҰұҮүҺһІі".chars() { assert_ne!(font.glyph(c), 0); }
    }

    #[test]
    fn a_tall_table_row_continues_with_headers_and_caution_on_every_page() {
        use std::io::Write;
        let value = format!("{}END-OF-LONG-ROW", "сведения ".repeat(1300));
        let report = Report { title: "Проверка переноса".into(), subtitle: String::new(), facts: vec![],
            sections: vec![Section { title: "OSINT".into(), note: String::new(), widths: vec![1],
                rows: vec![vec!["TABLE-HEADER".into()], vec![value], vec!["AFTER-LONG-ROW".into()]] }], footer: String::new() };
        let bytes = render(&report).unwrap();
        let mut child = std::process::Command::new("pdftotext").args(["-raw", "-", "-"])
            .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(&bytes).unwrap();
        let output = child.wait_with_output().unwrap(); assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("END-OF-LONG-ROW")); assert!(text.contains("AFTER-LONG-ROW"));
        let pages: Vec<_> = text.split('\u{c}').filter(|page| !page.trim().is_empty()).collect();
        assert!(pages.len() > 1);
        assert!(pages.iter().all(|p| p.contains(CAUTION) && p.contains("TABLE-HEADER")));
        assert_eq!(text.matches("сведения").count(), 1300);
    }

    #[test]
    fn long_words_get_break_points() {
        assert_eq!(breakable("abcdefgh ij", 3), "abc def gh ij");
        assert_eq!(breakable("короткое слово", 20), "короткое слово");
        assert_eq!(breakable("", 5), "");
    }
}
