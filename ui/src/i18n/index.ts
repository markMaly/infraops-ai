import i18n from "i18next";
import { initReactI18next } from "react-i18next";
import en from "./en.json";
import sk from "./sk.json";

void i18n.use(initReactI18next).init({
  resources: {
    en: { translation: en },
    sk: { translation: sk },
  },
  lng: "sk",
  fallbackLng: "en",
  interpolation: { escapeValue: false },
});

export default i18n;

export function setLanguage(lang: string) {
  void i18n.changeLanguage(lang === "en" ? "en" : "sk");
  document.documentElement.lang = lang === "en" ? "en" : "sk";
}
