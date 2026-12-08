let currentUser = null;

function showAlert(msg, type = 'error') {
    const box = document.getElementById('alert-box');
    box.textContent = msg;
    box.className = `alert alert-${type}`;
    box.classList.remove('hidden');
    setTimeout(() => box.classList.add('hidden'), 5000);
}

async function checkAuth() {
    const res = await fetch('/api/me');
    if (res.ok) {
        currentUser = await res.json();
        document.getElementById('auth-section').classList.add('hidden');
        document.getElementById('app-section').classList.remove('hidden');
        document.getElementById('user-bar').classList.remove('hidden');
        document.getElementById('user-info').textContent = `Zalogowany: ${currentUser.username} (${currentUser.role})`;
        loadTickets();
    } else {
        currentUser = null;
        document.getElementById('auth-section').classList.remove('hidden');
        document.getElementById('app-section').classList.add('hidden');
        document.getElementById('user-bar').classList.add('hidden');
    }
}

document.getElementById('register-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const username = document.getElementById('reg-username').value;
    const password = document.getElementById('reg-password').value;
    const res = await fetch('/api/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
    });
    const data = await res.json();
    if (res.ok) {
        showAlert(data.message, 'success');
        e.target.reset();
    } else {
        showAlert(data.error, 'error');
    }
});

document.getElementById('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const username = document.getElementById('login-username').value;
    const password = document.getElementById('login-password').value;
    const res = await fetch('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
    });
    const data = await res.json();
    if (res.ok) {
        showAlert('Zalogowano pomyślnie!', 'success');
        e.target.reset();
        checkAuth();
    } else {
        showAlert(data.error, 'error');
    }
});

document.getElementById('logout-btn').addEventListener('click', async () => {
    await fetch('/api/logout', { method: 'POST' });
    showAlert('Wylogowano.', 'success');
    checkAuth();
});

document.getElementById('ticket-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const title = document.getElementById('ticket-title').value;
    const description = document.getElementById('ticket-desc').value;
    const res = await fetch('/api/tickets', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title, description })
    });
    const data = await res.json();
    if (res.ok) {
        showAlert(data.message, 'success');
        e.target.reset();
        loadTickets();
    } else {
        showAlert(data.error, 'error');
    }
});

async function loadTickets() {
    const res = await fetch('/api/tickets');
    if (!res.ok) return;
    const tickets = await res.json();
    const list = document.getElementById('tickets-list');
    list.innerHTML = '';

    for (const t of tickets) {
        const card = document.createElement('div');
        card.className = 'card';

        const h3 = document.createElement('h3');
        h3.textContent = `#${t.id} ${t.title} `;

        const badge = document.createElement('span');
        badge.className = `badge ${t.status === 'otwarte' ? 'badge-open' : 'badge-closed'}`;
        badge.textContent = t.status;
        h3.appendChild(badge);

        const meta = document.createElement('small');
        meta.textContent = `Autor: ${t.author} | Data: ${t.created_at}`;

        const desc = document.createElement('p');
        desc.textContent = t.description;

        card.append(h3, meta, desc);

        // Przycisk zamykania (widoczny dla autora lub admina, gdy zgłoszenie jest otwarte)
        if (t.status === 'otwarte' && (currentUser.id === t.user_id || currentUser.role === 'admin')) {
            const closeBtn = document.createElement('button');
            closeBtn.className = 'btn-danger';
            closeBtn.textContent = 'Zamknij zgłoszenie';
            closeBtn.onclick = () => closeTicket(t.id);
            card.appendChild(closeBtn);
        }

        // Sekcja komentarzy
        const commentsBox = document.createElement('div');
        commentsBox.className = 'comments-box';

        const cRes = await fetch(`/api/tickets/${t.id}/comments`);
        const comments = cRes.ok ? await cRes.json() : [];

        comments.forEach(c => {
            const item = document.createElement('div');
            item.className = 'comment-item';
            item.textContent = `${c.author}: ${c.content}`; // Ochrona XSS
            commentsBox.appendChild(item);
        });

        // Formularz dodawania komentarza (dostępny też dla zamkniętych, żeby przetestować regułę serwerową)
        const form = document.createElement('form');
        form.style.marginTop = '0.8rem';
        const input = document.createElement('input');
        input.placeholder = 'Dodaj komentarz...';
        input.required = true;
        const btn = document.createElement('button');
        btn.type = 'submit';
        btn.textContent = 'Wyślij komentarz';

        form.onsubmit = async (e) => {
            e.preventDefault();
            const r = await fetch(`/api/tickets/${t.id}/comments`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ content: input.value })
            });
            const data = await r.json();
            if (r.ok) {
                showAlert(data.message, 'success');
                loadTickets();
            } else {
                showAlert(data.error, 'error');
            }
        };

        form.append(input, btn);
        commentsBox.appendChild(form);
        card.appendChild(commentsBox);
        list.appendChild(card);
    }
}

async function closeTicket(id) {
    const res = await fetch(`/api/tickets/${id}/close`, { method: 'PATCH' });
    const data = await res.json();
    if (res.ok) {
        showAlert(data.message, 'success');
        loadTickets();
    } else {
        showAlert(data.error, 'error');
    }
}

checkAuth();