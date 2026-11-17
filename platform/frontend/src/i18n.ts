import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';
import { en, kk, ru } from './locales';

export const LANGUAGES = [
  { code: 'ru', label: 'Русский' },
  { code: 'kk', label: 'Қазақша' },
  { code: 'en', label: 'English' },
] as const;

const saved = (() => { try { return localStorage.getItem('tip_lang'); } catch { return null; } })();

void i18n.use(initReactI18next).init({
  resources: { ru: { translation: ru }, en: { translation: en }, kk: { translation: kk } },
  lng: saved && LANGUAGES.some((l) => l.code === saved) ? saved : 'ru',
  fallbackLng: 'ru',
  interpolation: { escapeValue: false }, // React сам экранирует текст
});

export function setLanguage(code: string) {
  void i18n.changeLanguage(code);
  document.documentElement.lang = code;
  try { localStorage.setItem('tip_lang', code); } catch { /* без сохранения */ }
}
document.documentElement.lang = i18n.language;

export default i18n;
