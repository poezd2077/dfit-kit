//! PDF-отчёты по инциденту и по сети. Шрифт DejaVu Sans встроен в программу,
//! поэтому кириллица и казахские буквы печатаются на любой машине.

use genpdf::elements::{Break, Paragraph, TableLayout};
use genpdf::fonts::{FontData, FontFamily};
use genpdf::style::{Color, Style};
use genpdf::{Alignment, Document, Element, Margins, SimplePageDecorator};

const REGULAR: &[u8] = include_bytes!("../assets/DejaVuSans.ttf");
const BOLD: &[u8] = include_bytes!("../assets/DejaVuSans-Bold.ttf");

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

fn fonts() -> Result<FontFamily<FontData>, genpdf::error::Error> {
    // Курсива в отчёте нет, поэтому наклонные начертания заменены прямыми.
    Ok(FontFamily {
        regular: FontData::new(REGULAR.to_vec(), None)?,
        bold: FontData::new(BOLD.to_vec(), None)?,
        italic: FontData::new(REGULAR.to_vec(), None)?,
        bold_italic: FontData::new(BOLD.to_vec(), None)?,
    })
}

/// Длинные значения без пробелов (ссылки, хеши) сами не переносятся:
/// вставляем пробел каждые `n` символов, чтобы они не вылезали из ячейки.
fn breakable(text: &str, n: usize) -> String {
    text.split_whitespace()
        .map(|word| {
            let chars: Vec<char> = word.chars().collect();
            chars.chunks(n).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join(" ")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn render(report: &Report) -> Result<Vec<u8>, genpdf::error::Error> {
    let mut doc = Document::new(fonts()?);
    doc.set_title(report.title.clone());
    doc.set_font_size(10);
    doc.set_line_spacing(1.25);
    let mut decorator = SimplePageDecorator::new();
    decorator.set_margins(Margins::trbl(16, 14, 16, 14));
    decorator.set_header(|_| Paragraph::new("Совпадение не доказывает принадлежность")
        .styled(Style::new().with_font_size(8).with_color(Color::Greyscale(110))));
    doc.set_page_decorator(decorator);

    let dim = Style::new().with_color(Color::Greyscale(110));
    let bold = Style::new().bold();
    doc.push(Paragraph::new(report.title.clone()).styled(Style::new().bold().with_font_size(16)));
    doc.push(Paragraph::new(report.subtitle.clone()).styled(dim));
    doc.push(Break::new(1));

    if !report.facts.is_empty() {
        let mut table = TableLayout::new(vec![2, 7]);
        for (name, value) in &report.facts {
            table
                .row()
                .element(Paragraph::new(name.clone()).styled(dim).padded(Margins::trbl(0, 2, 1, 0)))
                .element(Paragraph::new(breakable(value, 50)).padded(Margins::trbl(0, 0, 1, 0)))
                .push()?;
        }
        doc.push(table);
    }

    for section in &report.sections {
        doc.push(Break::new(1));
        doc.push(Paragraph::new(section.title.clone()).styled(Style::new().bold().with_font_size(12)));
        if !section.note.is_empty() {
            doc.push(Paragraph::new(section.note.clone()).styled(dim));
        }
        if section.rows.len() > 1 {
            doc.push(Break::new(0.4));
            let total: usize = section.widths.iter().sum::<usize>().max(1);
            let mut table = TableLayout::new(section.widths.clone());
            for (n, row) in section.rows.iter().enumerate() {
                let mut line = table.row();
                for (cell, width) in row.iter().zip(&section.widths) {
                    // Слово шире столбца библиотека молча выбрасывает, поэтому режем длинные
                    // слова на куски, которые заведомо помещаются: столбец занимает свою долю
                    // от 182 мм ширины листа, знак 10-го кегля — около 2,7 мм с запасом.
                    let chunk = ((width * 182 / total) as f64 / 2.7) as usize;
                    let chunk = chunk.max(4);
                    let p = Paragraph::new(breakable(cell, chunk));
                    let p = if n == 0 { p.styled(bold) } else { p.styled(Style::new()) };
                    line = line.element(p.padded(Margins::trbl(0, 2, 1, 0)));
                }
                line.push()?;
            }
            doc.push(table);
        }
    }

    doc.push(Break::new(1.5));
    doc.push(Paragraph::new(report.footer.clone()).aligned(Alignment::Left).styled(dim.with_font_size(8)));

    let mut out = Vec::new();
    doc.render(&mut out)?;
    Ok(out)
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
    fn long_words_get_break_points() {
        assert_eq!(breakable("abcdefgh ij", 3), "abc def gh ij");
        assert_eq!(breakable("короткое слово", 20), "короткое слово");
        assert_eq!(breakable("", 5), "");
    }
}
