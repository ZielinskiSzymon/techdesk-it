const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const path = require('path');
const db = require('./database');

const app = express();
const PORT = 3000;

// 1. Nagłówki bezpieczeństwa HTTP (CSP, X-Frame-Options, itp.)
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            scriptSrc: ["'self'"],
            styleSrc: ["'self'", "'unsafe-inline'"]
        }
    }
}));

app.use(express.json({ limit: '100kb' }));
app.use(express.static(path.join(__dirname, 'public')));

// 2. Bezpieczne sesje
app.use(session({
    secret: crypto.randomBytes(32).toString('hex'),
    resave: false,
    saveUninitialized: true,
    cookie: {
        httpOnly: true,
        sameSite: 'strict',
        maxAge: 3600000
    }
}));

// 3. Funkcja zapisująca zdarzenia bezpieczeństwa (Audit Log)
function logAudit(req, action, details, severity = 'INFO', customUser = null) {
    const username = customUser || req.session?.username || 'Anonim';
    const ip = req.ip || req.connection.remoteAddress || 'unknown';
    db.run(
        'INSERT INTO audit_logs (username, action, details, ip, severity) VALUES (?, ?, ?, ?, ?)',
        [username, action, details, ip, severity]
    );
}

// 4. Ochrona przed Brute-Force na logowaniu i rejestracji
const authLimiter = rateLimit({
    windowMs: 5 * 60 * 1000,
    max: 10,
    message: { error: 'Zbyt wiele prób z tego adresu IP. Spróbuj ponownie za 5 minut.' },
    handler: (req, res, next, options) => {
        logAudit(req, 'RATE_LIMIT', `Przekroczono limit zapytań na ${req.path}`, 'WARNING');
        res.status(options.statusCode).json(options.message);
    }
});

// 5. Ochrona przed CSRF
app.get('/api/csrf-token', (req, res) => {
    if (!req.session.csrfToken) {
        req.session.csrfToken = crypto.randomBytes(24).toString('hex');
    }
    res.json({ csrfToken: req.session.csrfToken });
});

function verifyCsrf(req, res, next) {
    const token = req.headers['x-csrf-token'];
    if (!token || token !== req.session.csrfToken) {
        logAudit(req, 'CSRF_BLOCK', `Nieprawidłowy token CSRF na ${req.method} ${req.path}`, 'CRITICAL');
        return res.status(403).json({ error: 'Błąd bezpieczeństwa (nieprawidłowy token CSRF). Odśwież stronę.' });
    }
    next();
}

function requireAuth(req, res, next) {
    if (!req.session.userId) {
        return res.status(401).json({ error: 'Brak dostępu. Zaloguj się.' });
    }
    next();
}

function requireAdmin(req, res, next) {
    if (req.session.role !== 'admin') {
        logAudit(req, 'ADMIN_DENIED', `Próba dostępu do panelu admina: ${req.path}`, 'CRITICAL');
        return res.status(403).json({ error: 'Brak uprawnień administratora.' });
    }
    next();
}

// --- AUTORYZACJA ---
app.post('/api/register', authLimiter, verifyCsrf, async (req, res) => {
    const { username, password } = req.body;
    const cleanUser = (username || '').trim();

    if (cleanUser.length < 3 || cleanUser.length > 25 || !/^[a-zA-Z0-9_.-]+$/.test(cleanUser)) {
        return res.status(400).json({ error: 'Login musi mieć 3-25 znaków (litery, cyfry, _, ., -).' });
    }

    const strongPass = /^(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?]).{8,}$/;
    if (!strongPass.test(password || '')) {
        return res.status(400).json({
            error: 'Hasło musi mieć min. 8 znaków, 1 wielką literę, 1 cyfrę i 1 znak specjalny.'
        });
    }

    try {
        const hashedPassword = await bcrypt.hash(password, 12);
        db.get('SELECT COUNT(*) as count FROM users', (err, row) => {
            const role = row && row.count === 0 ? 'admin' : 'user';
            db.run(
                'INSERT INTO users (username, password, role) VALUES (?, ?, ?)',
                [cleanUser, hashedPassword, role],
                function (err) {
                    if (err) {
                        return res.status(400).json({ error: 'Taki użytkownik już istnieje.' });
                    }
                    logAudit(req, 'REGISTER', `Utworzono konto (${role})`, 'INFO', cleanUser);
                    res.status(201).json({ message: `Konto utworzone (rola: ${role}). Możesz się zalogować.` });
                }
            );
        });
    } catch {
        res.status(500).json({ error: 'Błąd serwera podczas rejestracji.' });
    }
});

app.post('/api/login', authLimiter, verifyCsrf, (req, res) => {
    const { username, password } = req.body;
    const cleanUser = (username || '').trim();

    if (!cleanUser || !password) {
        return res.status(400).json({ error: 'Podaj login i hasło.' });
    }

    db.get('SELECT * FROM users WHERE username = ?', [cleanUser], async (err, user) => {
        if (err || !user) {
            logAudit(req, 'LOGIN_FAIL', 'Nieudane logowanie (brak użytkownika)', 'WARNING', cleanUser);
            return res.status(401).json({ error: 'Nieprawidłowy login lub hasło.' });
        }
        if (!user.is_active) {
            logAudit(req, 'LOGIN_BLOCKED', 'Próba logowania na zablokowane konto', 'CRITICAL', cleanUser);
            return res.status(403).json({ error: 'Twoje konto zostało zablokowane przez administratora.' });
        }

        const match = await bcrypt.compare(password, user.password);
        if (!match) {
            logAudit(req, 'LOGIN_FAIL', 'Nieudane logowanie (błędne hasło)', 'WARNING', cleanUser);
            return res.status(401).json({ error: 'Nieprawidłowy login lub hasło.' });
        }

        req.session.userId = user.id;
        req.session.username = user.username;
        req.session.role = user.role;
        logAudit(req, 'LOGIN_OK', 'Zalogowano pomyślnie', 'INFO', user.username);
        res.json({ id: user.id, username: user.username, role: user.role });
    });
});

app.post('/api/logout', verifyCsrf, (req, res) => {
    logAudit(req, 'LOGOUT', 'Wylogowano użytkownika', 'INFO');
    req.session.destroy();
    res.json({ message: 'Wylogowano pomyślnie.' });
});

app.get('/api/me', (req, res) => {
    if (!req.session.userId) return res.status(401).json({ loggedIn: false });
    res.json({
        loggedIn: true,
        id: req.session.userId,
        username: req.session.username,
        role: req.session.role
    });
});

// --- ZGŁOSZENIA ---
app.get('/api/tickets', requireAuth, (req, res) => {
    const sql = `
        SELECT t.*, u.username AS author
        FROM tickets t
        JOIN users u ON t.user_id = u.id
        ORDER BY
            CASE t.status WHEN 'otwarte' THEN 1 WHEN 'w trakcie' THEN 2 ELSE 3 END,
            t.created_at DESC
    `;
    db.all(sql, [], (err, tickets) => {
        if (err) return res.status(500).json({ error: 'Błąd pobierania zgłoszeń.' });
        res.json(tickets);
    });
});

app.post('/api/tickets', requireAuth, verifyCsrf, (req, res) => {
    const { title, description, category, priority } = req.body;
    const validCategories = ['Sprzęt', 'Sieć', 'Oprogramowanie', 'Bezpieczeństwo', 'Inne'];
    const validPriorities = ['Niski', 'Średni', 'Wysoki', 'Krytyczny'];

    if (!title || title.trim().length < 3 || !description || description.trim().length < 5) {
        return res.status(400).json({ error: 'Tytuł (min. 3 znaki) i opis (min. 5 znaków) są wymagane.' });
    }
    const cat = validCategories.includes(category) ? category : 'Oprogramowanie';
    const prio = validPriorities.includes(priority) ? priority : 'Średni';

    db.run(
        'INSERT INTO tickets (user_id, title, description, category, priority) VALUES (?, ?, ?, ?, ?)',
        [req.session.userId, title.trim(), description.trim(), cat, prio],
        function (err) {
            if (err) return res.status(500).json({ error: 'Błąd zapisu zgłoszenia.' });
            logAudit(req, 'TICKET_CREATE', `Dodano zgłoszenie #${this.lastID} [${prio}]`, 'INFO');
            res.status(201).json({ id: this.lastID, message: 'Zgłoszenie dodane pomyślnie.' });
        }
    );
});

app.patch('/api/tickets/:id/progress', requireAuth, requireAdmin, verifyCsrf, (req, res) => {
    const ticketId = req.params.id;
    db.get('SELECT status FROM tickets WHERE id = ?', [ticketId], (err, ticket) => {
        if (err || !ticket) return res.status(404).json({ error: 'Zgłoszenie nie istnieje.' });
        if (ticket.status === 'zamknięte') {
            return res.status(400).json({ error: 'Nie można wznowić zamkniętego zgłoszenia.' });
        }
        db.run('UPDATE tickets SET status = "w trakcie" WHERE id = ?', [ticketId], (err) => {
            if (err) return res.status(500).json({ error: 'Błąd aktualizacji.' });
            logAudit(req, 'TICKET_PROGRESS', `Zgłoszenie #${ticketId} oznaczone jako w trakcie`, 'INFO');
            res.json({ message: 'Status zmieniony na "w trakcie".' });
        });
    });
});

app.patch('/api/tickets/:id/close', requireAuth, verifyCsrf, (req, res) => {
    const ticketId = req.params.id;
    db.get('SELECT * FROM tickets WHERE id = ?', [ticketId], (err, ticket) => {
        if (err || !ticket) return res.status(404).json({ error: 'Zgłoszenie nie istnieje.' });

        if (ticket.user_id !== req.session.userId && req.session.role !== 'admin') {
            logAudit(req, 'IDOR_ATTEMPT', `Próba zamknięcia cudzego zgłoszenia #${ticketId}`, 'CRITICAL');
            return res.status(403).json({
                error: 'Brak uprawnień: Tylko autor zgłoszenia lub administrator może je zamknąć.'
            });
        }
        if (ticket.status === 'zamknięte') {
            return res.status(400).json({ error: 'Zgłoszenie jest już zamknięte.' });
        }

        db.run('UPDATE tickets SET status = "zamknięte" WHERE id = ?', [ticketId], (err) => {
            if (err) return res.status(500).json({ error: 'Błąd zamykania zgłoszenia.' });
            logAudit(req, 'TICKET_CLOSE', `Zamknięto zgłoszenie #${ticketId}`, 'INFO');
            res.json({ message: 'Zgłoszenie zostało zamknięte.' });
        });
    });
});

// --- KOMENTARZE ---
app.get('/api/tickets/:id/comments', requireAuth, (req, res) => {
    const sql = `
        SELECT c.*, u.username AS author, u.role AS author_role
        FROM comments c
        JOIN users u ON c.user_id = u.id
        WHERE c.ticket_id = ?
        ORDER BY c.created_at ASC
    `;
    db.all(sql, [req.params.id], (err, comments) => {
        if (err) return res.status(500).json({ error: 'Błąd pobierania komentarzy.' });
        res.json(comments);
    });
});

app.post('/api/tickets/:id/comments', requireAuth, verifyCsrf, (req, res) => {
    const ticketId = req.params.id;
    const { content } = req.body;

    if (!content || content.trim().length < 2) {
        return res.status(400).json({ error: 'Komentarz musi mieć co najmniej 2 znaki.' });
    }

    db.get('SELECT status FROM tickets WHERE id = ?', [ticketId], (err, ticket) => {
        if (err || !ticket) return res.status(404).json({ error: 'Zgłoszenie nie istnieje.' });

        if (ticket.status === 'zamknięte') {
            logAudit(req, 'RULE_VIOLATION', `Próba komentarza w zamkniętym zgłoszeniu #${ticketId}`, 'WARNING');
            return res.status(400).json({
                error: 'Operacja odrzucona: Nie można dodać komentarza do zamkniętego zgłoszenia.'
            });
        }

        db.run(
            'INSERT INTO comments (ticket_id, user_id, content) VALUES (?, ?, ?)',
            [ticketId, req.session.userId, content.trim()],
            function (err) {
                if (err) return res.status(500).json({ error: 'Błąd zapisu komentarza.' });
                logAudit(req, 'COMMENT_ADD', `Dodano komentarz do zgłoszenia #${ticketId}`, 'INFO');
                res.status(201).json({ id: this.lastID, message: 'Komentarz został dodany.' });
            }
        );
    });
});

// --- PANEL ADMINISTRATORA ---
app.get('/api/admin/logs', requireAuth, requireAdmin, (req, res) => {
    db.all('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 50', [], (err, logs) => {
        if (err) return res.status(500).json({ error: 'Błąd pobierania logów.' });
        res.json(logs);
    });
});

app.get('/api/admin/users', requireAuth, requireAdmin, (req, res) => {
    db.all('SELECT id, username, role, is_active, created_at FROM users ORDER BY id ASC', [], (err, users) => {
        if (err) return res.status(500).json({ error: 'Błąd pobierania użytkowników.' });
        res.json(users);
    });
});

app.patch('/api/tickets/:id', requireAuth, verifyCsrf, (req, res) => {
    const ticketId = req.params.id;
    const { title, description, priority } = req.body;
    const validPriorities = ['Niski', 'Średni', 'Wysoki', 'Krytyczny'];

    if (!title || title.trim().length < 3 || !description || description.trim().length < 5) {
        return res.status(400).json({ error: 'Tytuł (min. 3 znaki) i opis (min. 5 znaków) są wymagane.' });
    }
    const prio = validPriorities.includes(priority) ? priority : 'Średni';

    db.get('SELECT * FROM tickets WHERE id = ?', [ticketId], (err, ticket) => {
        if (err || !ticket) return res.status(404).json({ error: 'Zgłoszenie nie istnieje.' });

        if (ticket.user_id !== req.session.userId && req.session.role !== 'admin') {
            logAudit(req, 'IDOR_EDIT', `Próba edycji cudzego zgłoszenia #${ticketId}`, 'CRITICAL');
            return res.status(403).json({ error: 'Brak uprawnień do edycji tego zgłoszenia.' });
        }
        if (ticket.status !== 'otwarte') {
            return res.status(400).json({ error: 'Można edytować tylko otwarte zgłoszenia.' });
        }

        db.run(
            'UPDATE tickets SET title = ?, description = ?, priority = ? WHERE id = ?',
            [title.trim(), description.trim(), prio, ticketId],
            (err) => {
                if (err) return res.status(500).json({ error: 'Błąd aktualizacji zgłoszenia.' });
                logAudit(req, 'TICKET_EDIT', `Edytowano zgłoszenie #${ticketId}`, 'INFO');
                res.json({ message: 'Zgłoszenie zostało zaktualizowane.' });
            }
        );
    });
});

// Eksport zgłoszeń do CSV (z ochroną przed CSV Injection)
app.get('/api/tickets/export/csv', requireAuth, (req, res) => {
    const sql = `
        SELECT t.id, t.title, t.category, t.priority, t.status, u.username AS author, t.created_at
        FROM tickets t
        JOIN users u ON t.user_id = u.id
        ORDER BY t.id DESC
    `;
    db.all(sql, [], (err, rows) => {
        if (err) return res.status(500).json({ error: 'Błąd eksportu CSV.' });

        const safeCsv = (val) => {
            let s = String(val ?? '').replace(/"/g, '""');
            if (/^[=+\-@]/.test(s)) s = "'" + s; // Ochrona przed CSV Formula Injection
            return `"${s}"`;
        };

        const header = 'ID;Tytul;Kategoria;Priorytet;Status;Autor;Data\n';
        const body = rows.map(r =>
            [r.id, r.title, r.category, r.priority, r.status, r.author, r.created_at].map(safeCsv).join(';')
        ).join('\n');

        logAudit(req, 'EXPORT_CSV', `Wyeksportowano ${rows.length} zgłoszeń do CSV`, 'INFO');
        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.setHeader('Content-Disposition', 'attachment; filename="techdesk-raport.csv"');
        res.send('\uFEFF' + header + body);
    });
});

// Zmiana hasła w profilu użytkownika
app.patch('/api/profile/password', requireAuth, verifyCsrf, (req, res) => {
    const { currentPassword, newPassword } = req.body;
    const strongPass = /^(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*()_+\-=[\]{};':"\\|,.<>/?]).{8,}$/;

    if (!currentPassword || !strongPass.test(newPassword || '')) {
        return res.status(400).json({
            error: 'Nowe hasło musi mieć min. 8 znaków, 1 wielką literę, 1 cyfrę i 1 znak specjalny.'
        });
    }

    db.get('SELECT password FROM users WHERE id = ?', [req.session.userId], async (err, user) => {
        if (err || !user) return res.status(404).json({ error: 'Użytkownik nie istnieje.' });

        const match = await bcrypt.compare(currentPassword, user.password);
        if (!match) {
            logAudit(req, 'PASS_CHANGE_FAIL', 'Błędne obecne hasło przy próbie zmiany', 'WARNING');
            return res.status(401).json({ error: 'Obecne hasło jest nieprawidłowe.' });
        }

        const hashed = await bcrypt.hash(newPassword, 12);
        db.run('UPDATE users SET password = ? WHERE id = ?', [hashed, req.session.userId], (err) => {
            if (err) return res.status(500).json({ error: 'Błąd zapisu nowego hasła.' });
            logAudit(req, 'PASS_CHANGED', 'Użytkownik zmienił hasło', 'INFO');
            res.json({ message: 'Hasło zostało zmienione pomyślnie.' });
        });
    });
});

app.listen(PORT, () => console.log(`TechDesk Pro działa na http://localhost:${PORT}`));