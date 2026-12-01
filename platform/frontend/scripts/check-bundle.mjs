// Бюджет основного чанка: ограничение проверяется для реального entry из HTML.
import { readFile, stat } from 'node:fs/promises';
import { resolve } from 'node:path';
const html = await readFile('dist/index.html', 'utf8');
const asset = html.match(/<script[^>]+src="([^"]+)"/)?.[1];
if (!asset?.startsWith('/assets/')) throw new Error('В сборке нет основного JS-файла');
const bytes = (await stat(resolve('dist', asset.slice(1)))).size;
if (bytes >= 300_000) throw new Error(`Основной JS-файл ${bytes} байт: превышен бюджет 300 КБ`);
console.log(`Основной JS-файл: ${bytes} байт (бюджет 300 КБ)`);
