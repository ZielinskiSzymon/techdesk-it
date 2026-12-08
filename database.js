const sqlite3 = require('sqlite3').verbose();
const path = require('path');

const db = new sqlite3.Database(path.join(__dirname, 'techdesk.db'));

db.serialize(() => {
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        role TEXT DEFAULT 'user',
        is_active INTEGER DEFAULT 1,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS assets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        type TEXT NOT NULL,
        serial_number TEXT UNIQUE NOT NULL,
        location TEXT NOT NULL,
        status TEXT DEFAULT 'Sprawny',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS tickets (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        assigned_to INTEGER DEFAULT NULL,
        asset_id INTEGER DEFAULT NULL,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        category TEXT DEFAULT 'Oprogramowanie',
        priority TEXT DEFAULT 'Średni',
        status TEXT DEFAULT 'otwarte',
        rating INTEGER DEFAULT NULL,
        sla_due_at DATETIME DEFAULT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id),
        FOREIGN KEY (assigned_to) REFERENCES users(id),
        FOREIGN KEY (asset_id) REFERENCES assets(id)
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ticket_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        content TEXT NOT NULL,
        is_internal INTEGER DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (ticket_id) REFERENCES tickets(id),
        FOREIGN KEY (user_id) REFERENCES users(id)
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        message TEXT NOT NULL,
        is_read INTEGER DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (user_id) REFERENCES users(id)
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS kb_articles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        category TEXT NOT NULL,
        content TEXT NOT NULL,
        author TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    db.run(`CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT,
        action TEXT NOT NULL,
        details TEXT,
        ip TEXT,
        severity TEXT DEFAULT 'INFO',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // Startowy sprzęt CMDB
    db.get('SELECT COUNT(*) as count FROM assets', (err, row) => {
        if (row && row.count === 0) {
            const stmt = db.prepare('INSERT INTO assets (name, type, serial_number, location, status) VALUES (?, ?, ?, ?, ?)');
            stmt.run('Switch Cisco Catalyst 2960', 'Sieć', 'CSC-2960-001', 'Sala 14 (Szafa RACK)', 'Sprawny');
            stmt.run('Stacja robocza PC-01', 'Komputer', 'DELL-OPT-7090-01', 'Sala 12', 'Sprawny');
            stmt.run('Projektor Epson EB-X49', 'Projektor', 'EPS-X49-2026', 'Sala 21', 'W serwisie');
            stmt.run('Router Mikrotik RB4011', 'Sieć', 'MKT-4011-MAIN', 'Serwerownia', 'Sprawny');
            stmt.finalize();
        }
    });

    // Startowe artykuły w Bazie Wiedzy
    db.get('SELECT COUNT(*) as count FROM kb_articles', (err, row) => {
        if (row && row.count === 0) {
            const stmt = db.prepare('INSERT INTO kb_articles (title, category, content, author) VALUES (?, ?, ?, ?)');
            stmt.run('Brak dostępu do sieci w pracowni', 'Sieć', 'Sprawdź diodę przy gnieździe RJ-45, uruchom wiersz poleceń i wpisz ipconfig /renew. Jeśli nadal brak połączenia, zgłoś numer stanowiska.', 'System');
            stmt.run('Jak ustawić silne hasło w TechDesk Pro?', 'Bezpieczeństwo', 'Hasło musi mieć minimum 8 znaków, w tym wielką literę, cyfrę oraz znak specjalny (np. !@#$). Nie używaj tego samego hasła w innych serwisach.', 'System');
            stmt.run('Monitor nie wyświetla obrazu', 'Sprzęt', 'Upewnij się, że kabel HDMI/DisplayPort jest dociśnięty po obu stronach oraz że na monitorze wybrane jest właściwe źródło sygnału (Input).', 'System');
            stmt.finalize();
        }
    });
});

module.exports = db;