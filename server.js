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

function logAudit(req, action, details, severity = 'INFO', customUser = null) {
    const username = customUser || req.session?.username || 'Anonim';
    const ip = req.ip || req.connection.remoteAddress || 'unknown';
    db.run(
        'INSERT INTO audit_logs (username, action, details, ip, severity) VALUES (?, ?, ?, ?, ?)',
        [username, action, details, ip, severity]
    );
}

function notifyUser(userId, message) {
    if (!userId) return;
    db.run('INSERT INTO notifications (user_id, message) VALUES (?, ?)', [userId, message]);
}

function calculateSla(priority) {
    const hoursMap = { Krytyczny: 2, Wysoki: 8, Średni: 24, Niski: 72 };
    const hours = hoursMap[priority] || 24;
    const due = new Date(Date.now() + hours * 3600 * 1000);
    return due.toISOString();
}

const authLimiter = rateLimit({
    windowMs: 5 * 60 * 1000,
    max: 10,
    message: { error: 'Zbyt wiele prób z tego adresu IP. Spróbuj ponownie za 5 minut.' },
    handler: (req, res, next, options) => {
        logAudit(req, 'RATE_LIMIT', `Przekroczono limit zapytań na ${req.path}`, 'WARNING');
        res.status(options.statusCode).json(options.message);
    }
});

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
        logAudit(req, 'ADMIN_DENIED', `Próba dostępu do funkcji admina: ${req.path}`, 'CRITICAL');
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
                    if (err) return res.status(400).json({ error: 'Taki użytkownik już istnieje.' });
                    logAudit(req, 'REGISTER', `Utworzono konto (${role})`, 'INFO', cleanUser);
                    notifyUser(this.lastID, `Witaj w TechDesk Pro! Twoje konto ma rolę: ${role}.`);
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

// --- POWIADOMIENIA ---
app.get('/api/notifications', requireAuth, (req, res) => {
    db.all(
        'SELECT * FROM notifications WHERE user_id = ? ORDER BY id DESC LIMIT 20',
        [req.session.userId],
        (err, rows) => {
            if (err) return res.status(500).json({ error: 'Błąd pobierania powiadomień.' });
            res.json(rows);
        }
    );
});

app.patch('/api/notifications/read-all', requireAuth, verifyCsrf, (req, res) => {
    db.run('UPDATE notifications SET is_read = 1 WHERE user_id = ?', [req.session.userId], (err) => {
        if (err) return res.status(500).json({ error: 'Błąd aktualizacji powiadomień.' });
        res.json({ message: 'Powiadomienia oznaczone jako przeczytane.' });
    });
});

// --- INWENTARZ SPRZĘTU (CMDB) ---
app.get('/api/assets', requireAuth, (req, res) => {
    db.all('SELECT * FROM assets ORDER BY id DESC', [], (err, rows) => {
        if (err) return res.status(500).json({ error: 'Błąd pobierania sprzętu.' });
        res.json(rows);
    });
});

app.post('/api/assets', requireAuth, requireAdmin, verifyCsrf, (req, res) => {
    const { name, type, serial_number, location, status } = req.body;
    if (!name || !serial_number || !location) {
        return res.status(400).json({ error: 'Nazwa, numer seryjny i lokalizacja są wymagane.' });
    }
    db.run(
        'INSERT INTO assets (name, type, serial_number, location, status) VALUES (?, ?, ?, ?, ?)',
        [name.trim(), type || 'Komputer', serial_number.trim(), location.trim(), status || 'Sprawny'],
        function (err) {
            if (err) return res.status(400).json({ error: 'Urządzenie o takim numerze seryjnym już istnieje.' });
            logAudit(req, 'ASSET_CREATE', `Dodano sprzęt ${name.trim()} (${serial_number.trim()})`, 'INFO');
            res.status(201).json({ id: this.lastID, message: 'Urządzenie dodane do inwentarza CMDB.' });
        }
    );
});

app.patch('/api/assets/:id/status', requireAuth, requireAdmin, verifyCsrf, (req, res) => {
    const validStatuses = ['Sprawny', 'W serwisie', 'Wycofany'];
    const newStatus = validStatuses.includes(req.body.status) ? req.body.status : 'Sprawny';
    db.run('UPDATE assets SET status = ? WHERE id = ?', [newStatus, req.params.id], function (err) {
        if (err || this.changes === 0) return res.status(404).json({ error: 'Urządzenie nie istnieje.' });
        logAudit(req, 'ASSET_STATUS', `Zmieniono status sprzętu #${req.params.id} na ${newStatus}`, 'INFO');
        res.json({ message: `Status urządzenia zmieniony na: ${newStatus}.` });
    });
});

// --- ZGŁOSZENIA ---
app.get('/api/tickets', requireAuth, (req, res) => {
    const sql = `
        SELECT t.*, u.username AS author, a.username AS assignee_name,
               ast.name AS asset_name, ast.serial_number AS asset_serial
        FROM tickets t
        JOIN users u ON t.user_id = u.id
        LEFT JOIN users a ON t.assigned_to = a.id
        LEFT JOIN assets ast ON t.asset_id = ast.id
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
    const { title, description, category, priority, asset_id } = req.body;
    const validCategories = ['Sprzęt', 'Sieć', 'Oprogramowanie', 'Bezpieczeństwo', 'Inne'];
    const validPriorities = ['Niski', 'Średni', 'Wysoki', 'Krytyczny'];

    if (!title || title.trim().length < 3 || !description || description.trim().length < 5) {
        return res.status(400).json({ error: 'Tytuł (min. 3 znaki) i opis (min. 5 znaków) są wymagane.' });
    }
    const cat = validCategories.includes(category) ? category : 'Oprogramowanie';
    const prio = validPriorities.includes(priority) ? priority : 'Średni';
    const assetIdVal = asset_id ? Number(asset_id) : null;
    const slaDue = calculateSla(prio);

    db.run(
        'INSERT INTO tickets (user_id, asset_id, title, description, category, priority, sla_due_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
        [req.session.userId, assetIdVal, title.trim(), description.trim(), cat, prio, slaDue],
        function (err) {
            if (err) return res.status(500).json({ error: 'Błąd zapisu zgłoszenia.' });
            const newId = this.lastID;
            logAudit(req, 'TICKET_CREATE', `Dodano zgłoszenie #${newId} [${prio}]`, 'INFO');

            if (prio === 'Krytyczny') {
                db.all('SELECT id FROM users WHERE role = "admin"', [], (e, admins) => {
                    (admins || []).forEach(adm => {
                        if (adm.id !== req.session.userId) {
                            notifyUser(adm.id, `ALARM SLA (2h): Nowe zgłoszenie KRYTYCZNE #${newId} (${title.trim()})`);
                        }
                    });
                });
            }
            res.status(201).json({ id: newId, message: 'Zgłoszenie dodane pomyślnie.' });
        }
    );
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
            'UPDATE tickets SET title = ?, description = ?, priority = ?, sla_due_at = ? WHERE id = ?',
            [title.trim(), description.trim(), prio, calculateSla(prio), ticketId],
            (err) => {
                if (err) return res.status(500).json({ error: 'Błąd aktualizacji zgłoszenia.' });
                logAudit(req, 'TICKET_EDIT', `Edytowano zgłoszenie #${ticketId}`, 'INFO');
                res.json({ message: 'Zgłoszenie zostało zaktualizowane.' });
            }
        );
    });
});

app.patch('/api/tickets/:id/progress', requireAuth, requireAdmin, verifyCsrf, (req, res) => {
    const ticketId = req.params.id;
    db.get('SELECT * FROM tickets WHERE id = ?', [ticketId], (err, ticket) => {
        if (err || !ticket) return res.status(404).json({ error: 'Zgłoszenie nie istnieje.' });
        if (ticket.status === 'zamknięte') {
            return res.status(400).json({ error: 'Nie można wznowić zamkniętego zgłoszenia.' });
        }
        db.run('UPDATE tickets SET status = "w trakcie", assigned_to = ? WHERE id = ?', [req.session.userId, ticketId], (err) => {
            if (err) return res.status(500).json({ error: 'Błąd aktualizacji.' });
            logAudit(req, 'TICKET_PROGRESS', `Zgłoszenie #${ticketId} przyjęte do realizacji`, 'INFO');
            if (ticket.user_id !== req.session.userId) {
                notifyUser(ticket.user_id, `Twoje zgłoszenie #${ticketId} zostało przyjęte do realizacji przez ${req.session.username}.`);
            }
            res.json({ message: 'Zgłoszenie przyjęte (status: w trakcie).' });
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
            if (ticket.user_id !== req.session.userId) {
                notifyUser(ticket.user_id, `Twoje zgłoszenie #${ticketId} zostało zamknięte. Możesz wystawić ocenę (1-5).`);
            }
            res.json({ message: 'Zgłoszenie zostało zamknięte.' });
        });
    });
});

app.post('/api/tickets/:id/rate', requireAuth, verifyCsrf, (req, res) => {
    const ticketId = req.params.id;
    const rating = Number(req.body.rating);
    if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
        return res.status(400).json({ error: 'Ocena musi być liczbą całkowitą od 1 do 5.' });
    }

    db.get('SELECT * FROM tickets WHERE id = ?', [ticketId], (err, ticket) => {
        if (err || !ticket) return res.status(404).json({ error: 'Zgłoszenie nie istnieje.' });
        if (ticket.user_id !== req.session.userId) {
            return res.status(403).json({ error: 'Tylko autor zgłoszenia może wystawić ocenę.' });
        }
        if (ticket.status !== 'zamknięte') {
            return res.status(400).json({ error: 'Można ocenić dopiero zamknięte zgłoszenie.' });
        }
        if (ticket.rating !== null) {
            return res.status(400).json({ error: 'To zgłoszenie zostało już ocenione.' });
        }

        db.run('UPDATE tickets SET rating = ? WHERE id = ?', [rating, ticketId], (err) => {
            if (err) return res.status(500).json({ error: 'Błąd zapisu oceny.' });
            logAudit(req, 'TICKET_RATED', `Oceniono zgłoszenie #${ticketId} na ${rating}/5`, 'INFO');
            res.json({ message: `Dziękujemy za ocenę (${rating}/5)!` });
        });
    });
});

app.delete('/api/tickets/:id', requireAuth, requireAdmin, verifyCsrf, (req, res) => {
    const ticketId = req.params.id;
    db.run('DELETE FROM comments WHERE ticket_id = ?', [ticketId], () => {
        db.run('DELETE FROM tickets WHERE id = ?', [ticketId], function (err) {
            if (err || this.changes === 0) return res.status(404).json({ error: 'Zgłoszenie nie istnieje.' });
            logAudit(req, 'TICKET_DELETE', `Usunięto zgłoszenie #${ticketId}`, 'WARNING');
            res.json({ message: `Zgłoszenie #${ticketId} zostało usunięte.` });
        });
    });
});

app.get('/api/tickets/export/csv', requireAuth, (req, res) => {
    const sql = `
        SELECT t.id, t.title, t.category, t.priority, t.status, t.rating, u.username AS author, t.created_at
        FROM tickets t
        JOIN users u ON t.user_id = u.id
        ORDER BY t.id DESC
    `;
    db.all(sql, [], (err, rows) => {
        if (err) return res.status(500).json({ error: 'Błąd eksportu CSV.' });
        const safeCsv = (val) => {
            let s = String(val ?? '').replace(/"/g, '""');
            if (/^[=+\-@]/.test(s)) s = "'" + s;
            return `"${s}"`;
        };
        const header = 'ID;Tytul;Kategoria;Priorytet;Status;Ocena;Autor;Data\n';
        const body = rows.map(r =>
            [r.id, r.title, r.category, r.priority, r.status, r.rating || '-', r.author, r.created_at].map(safeCsv).join(';')
        ).join('\n');

        logAudit(req, 'EXPORT_CSV', `Wyeksportowano ${rows.length} zgłoszeń do CSV`, 'INFO');
        res.setHeader('Content-Type', 'text/csv; charset=utf-8');
        res.setHeader('Content-Disposition', 'attachment; filename="techdesk-raport.csv"');
        res.send('\uFEFF' + header + body);
    });
});

// --- KOMENTARZE ---
app.get('/api/tickets/:id/comments', requireAuth, (req, res) => {
    const isAdmin = req.session.role === 'admin';
    const sql = `
        SELECT c.*, u.username AS author, u.role AS author_role
        FROM comments c
        JOIN users u ON c.user_id = u.id
        WHERE c.ticket_id = ? ${isAdmin ? '' : 'AND c.is_internal = 0'}
        ORDER BY c.created_at ASC
    `;
    db.all(sql, [req.params.id], (err, comments) => {
        if (err) return res.status(500).json({ error: 'Błąd pobierania komentarzy.' });
        res.json(comments);
    });
});

app.post('/api/tickets/:id/comments', requireAuth, verifyCsrf, (req, res) => {
    const ticketId = req.params.id;
    const { content, isInternal } = req.body;
    const internalFlag = (isInternal && req.session.role === 'admin') ? 1 : 0;

    if (!content || content.trim().length < 2) {
        return res.status(400).json({ error: 'Komentarz musi mieć co najmniej 2 znaki.' });
    }

    db.get('SELECT * FROM tickets WHERE id = ?', [ticketId], (err, ticket) => {
        if (err || !ticket) return res.status(404).json({ error: 'Zgłoszenie nie istnieje.' });
        if (ticket.status === 'zamknięte') {
            logAudit(req, 'RULE_VIOLATION', `Próba komentarza w zamkniętym zgłoszeniu #${ticketId}`, 'WARNING');
            return res.status(400).json({
                error: 'Operacja odrzucona: Nie można dodać komentarza do zamkniętego zgłoszenia.'
            });
        }

        db.run(
            'INSERT INTO comments (ticket_id, user_id, content, is_internal) VALUES (?, ?, ?, ?)',
            [ticketId, req.session.userId, content.trim(), internalFlag],
            function (err) {
                if (err) return res.status(500).json({ error: 'Błąd zapisu komentarza.' });
                logAudit(req, 'COMMENT_ADD', `Dodano ${internalFlag ? 'notatkę wewnętrzną' : 'komentarz'} do #${ticketId}`, 'INFO');
                if (!internalFlag && ticket.user_id !== req.session.userId) {
                    notifyUser(ticket.user_id, `Nowy komentarz od ${req.session.username} w zgłoszeniu #${ticketId}.`);
                }
                res.status(201).json({ id: this.lastID, message: internalFlag ? 'Dodano notatkę wewnętrzną.' : 'Komentarz został dodany.' });
            }
        );
    });
});

// --- BAZA WIEDZY (FAQ) ---
app.get('/api/kb', requireAuth, (req, res) => {
    db.all('SELECT * FROM kb_articles ORDER BY id DESC', [], (err, articles) => {
        if (err) return res.status(500).json({ error: 'Błąd pobierania Bazy Wiedzy.' });
        res.json(articles);
    });
});

app.post('/api/kb', requireAuth, requireAdmin, verifyCsrf, (req, res) => {
    const { title, category, content } = req.body;
    if (!title || title.trim().length < 3 || !content || content.trim().length < 10) {
        return res.status(400).json({ error: 'Tytuł (min. 3 znaki) i treść (min. 10 znaków) są wymagane.' });
    }
    db.run(
        'INSERT INTO kb_articles (title, category, content, author) VALUES (?, ?, ?, ?)',
        [title.trim(), category || 'Inne', content.trim(), req.session.username],
        function (err) {
            if (err) return res.status(500).json({ error: 'Błąd zapisu artykułu.' });
            logAudit(req, 'KB_CREATE', `Dodano artykuł KB #${this.lastID}`, 'INFO');
            res.status(201).json({ message: 'Artykuł dodany do Bazy Wiedzy.' });
        }
    );
});

// --- PROFIL ---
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

// --- PANEL ADMINISTRATORA ---
app.get('/api/admin/stats', requireAuth, requireAdmin, (req, res) => {
    db.all('SELECT category, COUNT(*) as count FROM tickets GROUP BY category', [], (err, byCategory) => {
        db.get('SELECT AVG(rating) as avgRating, COUNT(rating) as ratedCount FROM tickets WHERE rating IS NOT NULL', [], (err2, ratings) => {
            res.json({
                byCategory: byCategory || [],
                avgRating: ratings && ratings.avgRating ? Number(ratings.avgRating.toFixed(2)) : 0,
                ratedCount: ratings ? ratings.ratedCount : 0
            });
        });
    });
});

app.get('/api/admin/logs', requireAuth, requireAdmin, (req, res) => {
    db.all('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 50', [], (err, logs) => {
        if (err) return res.status(500).json({ error: 'Błąd pobierania logów.' });
        res.json(logs);
    });
});

app.get('/api/admin/logs/export', requireAuth, requireAdmin, (req, res) => {
    db.all('SELECT * FROM audit_logs ORDER BY id DESC', [], (err, logs) => {
        if (err) return res.status(500).json({ error: 'Błąd eksportu logów.' });
        logAudit(req, 'EXPORT_LOGS', `Wyeksportowano ${logs.length} wpisów Audit Log (JSON)`, 'INFO');
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader('Content-Disposition', 'attachment; filename="techdesk-audit-logs.json"');
        res.send(JSON.stringify(logs, null, 2));
    });
});

app.get('/api/admin/users', requireAuth, requireAdmin, (req, res) => {
    db.all('SELECT id, username, role, is_active, created_at FROM users ORDER BY id ASC', [], (err, users) => {
        if (err) return res.status(500).json({ error: 'Błąd pobierania użytkowników.' });
        res.json(users);
    });
});

app.patch('/api/admin/users/:id/toggle', requireAuth, requireAdmin, verifyCsrf, (req, res) => {
    const targetId = Number(req.params.id);
    if (targetId === req.session.userId) return res.status(400).json({ error: 'Nie możesz zablokować własnego konta.' });

    db.get('SELECT username, is_active FROM users WHERE id = ?', [targetId], (err, user) => {
        if (err || !user) return res.status(404).json({ error: 'Użytkownik nie istnieje.' });
        const newState = user.is_active ? 0 : 1;
        db.run('UPDATE users SET is_active = ? WHERE id = ?', [newState, targetId], (err) => {
            if (err) return res.status(500).json({ error: 'Błąd aktualizacji.' });
            logAudit(req, 'USER_TOGGLE', `${newState ? 'Odblokowano' : 'Zablokowano'} konto ${user.username}`, 'WARNING');
            res.json({ message: `Konto ${user.username} zostało ${newState ? 'odblokowane' : 'zablokowane'}.` });
        });
    });
});

app.patch('/api/admin/users/:id/role', requireAuth, requireAdmin, verifyCsrf, (req, res) => {
    const targetId = Number(req.params.id);
    if (targetId === req.session.userId) return res.status(400).json({ error: 'Nie możesz zmienić własnej roli.' });

    db.get('SELECT username, role FROM users WHERE id = ?', [targetId], (err, user) => {
        if (err || !user) return res.status(404).json({ error: 'Użytkownik nie istnieje.' });
        const newRole = user.role === 'admin' ? 'user' : 'admin';
        db.run('UPDATE users SET role = ? WHERE id = ?', [newRole, targetId], (err) => {
            if (err) return res.status(500).json({ error: 'Błąd zmiany roli.' });
            logAudit(req, 'ROLE_CHANGE', `Zmieniono rolę ${user.username} na ${newRole}`, 'WARNING');
            res.json({ message: `Zmieniono rolę użytkownika ${user.username} na ${newRole}.` });
        });
    });
});

app.listen(PORT, () => console.log(`TechDesk Pro v3 działa na http://localhost:${PORT}`));