// Миграции встраиваются в программу при сборке. Без этой строки cargo не видит
// новые файлы в папке migrations и оставляет старую сборку.
fn main() {
    println!("cargo:rerun-if-changed=migrations");
}
