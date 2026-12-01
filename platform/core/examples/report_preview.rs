//! Образец отчёта без базы и персональных данных: cargo run -p tip-core --example report_preview -- /tmp/report.pdf
use tip_core::report::{render, Report, Section};
fn main() {
    let mut rows = vec![vec!["Индикатор и сведения".into(), "Источник".into(), "Ссылка".into(), "Дата / кто".into()]];
    for n in 1..=28 {
        rows.push(vec![format!("domain: example.kz\nИстория сайта, запись {n}. Қазақша: тергеуші, өтінім, ұқсас."),
            "archive.urx".into(), format!("https://archive.example/{}/snapshot/{n}", "long-domain-path-".repeat(5)), "2026-11-20 11:12:13 UTC\nследователь".into()]);
    }
    let report = Report { title: "Инцидент #12 · Проверка отчёта".into(), subtitle: "Threat Intelligence Platform · образец".into(),
        facts: vec![("Статус".into(), "открыт".into())], sections: vec![Section {
            title: "Результаты OSINT и находки Collector".into(), note: "Совпадение не доказывает принадлежность".into(), widths: vec![5,3,6,4], rows }],
        footer: "Связь — это совпадение признаков, а не доказательство.".into() };
    std::fs::write(std::env::args().nth(1).expect("укажите путь PDF"), render(&report).unwrap()).unwrap();
}
