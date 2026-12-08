# TechDesk – System Zgłoszeń IT

**Autor:** Szymon Zieliński i Mateusz Ogonek

## Cel aplikacji
Aplikacja webowa dla pracowni szkolnej/firmy umożliwiająca zgłaszanie usterek IT, śledzenie ich statusu, komentowanie postępów oraz zamykanie rozwiązanych problemów.

## Funkcjonalności
1. Rejestracja i logowanie użytkowników (sesje + haszowanie haseł `bcryptjs`).
2. Dodawanie nowych zgłoszeń IT oraz przeglądanie listy zgłoszeń (tylko dla zalogowanych).
3. Komentowanie zgłoszeń (Etap IV).
4. Zamykanie zgłoszeń przez autora lub administratora (Etap IV).

## Zabezpieczenia i testy
1. **Haszowanie haseł:** Hasła zapisywane w SQLite wyłącznie jako hash `bcrypt` (10 rund).
2. **Kontrola dostępu (IDOR):** Próba zamknięcia cudzego zgłoszenia przez zmianę ID w żądaniu kończy się błędem `403 Forbidden`.
3. **Reguła biznesowa (walidacja serwerowa):** Próba dodania komentarza do zamkniętego zgłoszenia zwraca błąd `400 Bad Request`.
4. **Ochrona przed XSS:** Treści użytkowników renderowane przez `textContent` – wpisanie `<b>Próba</b>` wyświetla się jako zwykły tekst.

## Uruchomienie lokalne
1. `git clone <link-do-repozytorium>`
2. `cd techdesk-it`
3. `npm install`
4. `node server.js`
5. Otwórz w przeglądarce: `http://localhost:3000`