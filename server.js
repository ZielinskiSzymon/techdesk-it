const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const path = require('path');
const db = require('./database');

const app = express();
const PORT = 3000;

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

app.use(session({
    secret: 'tajny_klucz_sesji_techdesk_2026',
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, maxAge: 3600000 }
}));

// Middleware blokujący dostęp niezalogowanym
function requireAuth(req, res, next) {
    if (!req.session.userId) {
        return res.status(401).json({ error: 'Brak dostępu. Zaloguj się, aby kontynuować.' });
    }
    next();
}

// --- AUTORYZACJA ---

app.post('/api/register', async (req, res) => {
    const { username, password } = req.body;

    if (!username || username.trim().length < 3) {
        return res.status(400).json({ error: 'Nazwa użytkownika musi mieć min. 3 znaki.' });
    }
    if (!password || password.length < 6) {
        return res.status(400).json({ error: 'Hasło musi mieć min. 6 znaków.' });
    }

    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        // Pierwszy użytkownik w bazie dostaje rolę admina, kolejni 'user'
        db.get('SELECT COUNT(*) as count FROM users', (err, row) => {
            const role = row && row.count === 0 ? 'admin' : 'user';
            db.run(
                'INSERT INTO users (username, password, role) VALUES (?, ?, ?)',
                [username.trim(), hashedPassword, role],
                function (err) {
                    if (err) {
                        return res.status(400).json({ error: 'Taki użytkownik już istnieje.' });
                    }
                    res.status(201).json({ message: 'Konto utworzone pomyślnie. Możesz się zalogować.' });
                }
            );
        });
    } catch {
        res.status(500).json({ error: 'Błąd serwera podczas rejestracji.' });
    }
});

app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    if (!username || !password) {
        return res.status(400).json({ error: 'Podaj nazwę użytkownika i hasło.' });
    }

    db.get('SELECT * FROM users WHERE username = ?', [username.trim()], async (err, user) => {
        if (err || !user) {
            return res.status(401).json({ error: 'Nieprawidłowy login lub hasło.' });
        }
        const match = await bcrypt.compare(password, user.password);
        if (!match) {
            return res.status(401).json({ error: 'Nieprawidłowy login lub hasło.' });
        }
        req.session.userId = user.id;
        req.session.username = user.username;
        req.session.role = user.role;
        res.json({ id: user.id, username: user.username, role: user.role });
    });
});

app.post('/api/logout', (req, res) => {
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

// --- PODSTAWOWE FUNKCJE (ETAP III) ---

app.get('/api/tickets', requireAuth, (req, res) => {
    const sql = `
        SELECT t.*, u.username AS author
        FROM tickets t
        JOIN users u ON t.user_id = u.id
        ORDER BY t.created_at DESC
    `;
    db.all(sql, [], (err, tickets) => {
        if (err) return res.status(500).json({ error: 'Błąd pobierania zgłoszeń.' });
        res.json(tickets);
    });
});

app.post('/api/tickets', requireAuth, (req, res) => {
    const { title, description } = req.body;
    if (!title || title.trim().length < 3 || !description || description.trim().length < 5) {
        return res.status(400).json({ error: 'Tytuł (min. 3 znaki) i opis (min. 5 znaków) są wymagane.' });
    }

    db.run(
        'INSERT INTO tickets (user_id, title, description) VALUES (?, ?, ?)',
        [req.session.userId, title.trim(), description.trim()],
        function (err) {
            if (err) return res.status(500).json({ error: 'Błąd zapisu zgłoszenia.' });
            res.status(201).json({ id: this.lastID, message: 'Zgłoszenie dodane.' });
        }
    );
});


// Pobieranie komentarzy do zgłoszenia
app.get('/api/tickets/:id/comments', requireAuth, (req, res) => {
    const sql = `
    SELECT c.*, u.username AS author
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

// Funkcja 1: Dodawanie komentarza + REGUŁA BIZNESOWA
app.post('/api/tickets/:id/comments', requireAuth, (req, res) => {
    const ticketId = req.params.id;
    const { content } = req.body;
    
    if (!content || content.trim().length < 2) {
        return res.status(400).json({ error: 'Komentarz musi mieć co najmniej 2 znaki.' });
    }
    
    db.get('SELECT status FROM tickets WHERE id = ?', [ticketId], (err, ticket) => {
        if (err || !ticket) {
            return res.status(404).json({ error: 'Zgłoszenie nie istnieje.' });
        }
        // REGUŁA: Do zamkniętego zgłoszenia nie można dodać komentarza
        if (ticket.status === 'zamknięte') {
            return res.status(400).json({
                error: 'Operacja odrzucona: Nie można dodać komentarza do zamkniętego zgłoszenia.'
            });
        }
        
        db.run(
            'INSERT INTO comments (ticket_id, user_id, content) VALUES (?, ?, ?)',
            [ticketId, req.session.userId, content.trim()],
            function (err) {
                if (err) return res.status(500).json({ error: 'Błąd zapisu komentarza.' });
                res.status(201).json({ id: this.lastID, message: 'Komentarz został dodany.' });
            }
        );
    });
});

// Funkcja 2: Zamykanie zgłoszenia + KONTROLA UPRAWNIEŃ (ochrona IDOR)
app.patch('/api/tickets/:id/close', requireAuth, (req, res) => {
    const ticketId = req.params.id;
    
    db.get('SELECT * FROM tickets WHERE id = ?', [ticketId], (err, ticket) => {
        if (err || !ticket) {
            return res.status(404).json({ error: 'Zgłoszenie nie istnieje.' });
        }
        // UPRAWNIENIA: Tylko autor lub admin może zamknąć zgłoszenie
        if (ticket.user_id !== req.session.userId && req.session.role !== 'admin') {
            return res.status(403).json({
                error: 'Brak uprawnień: Tylko autor zgłoszenia lub administrator może je zamknąć.'
            });
        }
        if (ticket.status === 'zamknięte') {
            return res.status(400).json({ error: 'Zgłoszenie jest już zamknięte.' });
        }
        
        db.run('UPDATE tickets SET status = "zamknięte" WHERE id = ?', [ticketId], (err) => {
            if (err) return res.status(500).json({ error: 'Błąd aktualizacji statusu.' });
            res.json({ message: 'Zgłoszenie zostało zamknięte.' });
        });
    });
});

app.listen(PORT, () => console.log(`Serwer działa na http://localhost:${PORT}`));