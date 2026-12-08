let currentUser = null;
let csrfToken = '';
let allTickets = [];

async function initCsrf() {
    const res = await fetch('/api/csrf-token');
    if (res.ok) {
        const data = await res.json();
        csrfToken = data.csrfToken;
    }
}

async function apiFetch(url, options = {}) {
    const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
    if (options.method && options.method !== 'GET') {
        headers['X-CSRF-Token'] = csrfToken;
    }
    return fetch(url, { ...options, headers });
}

function showAlert(msg, type = 'error') {
    const box = document.getElementById('alert-box');
    box.textContent = msg;
    box.className = `alert alert-${type}`;
    box.classList.remove('hidden');
    setTimeout(() => box.classList.add('hidden'), 5000);
}

function switchTab(activeId) {
    ['tickets', 'profile', 'admin'].forEach(name => {
        document.getElementById(`tab-${name}`).classList.toggle('active', name === activeId);
        document.getElementById(`${name}-view`).classList.toggle('hidden', name !== activeId);
    });
    if (activeId === 'tickets') loadTickets();
    if (activeId === 'admin') loadAdminPanel();
}

document.getElementById('tab-tickets').addEventListener('click', () => switchTab('tickets'));
document.getElementById('tab-profile').addEventListener('click', () => switchTab('profile'));
document.getElementById('tab-admin').addEventListener('click', () => switchTab('admin'));

async function checkAuth() {
    await initCsrf();
    const res = await fetch('/api/me');
    if (res.ok) {
        currentUser = await res.json();
        document.getElementById('auth-section').classList.add('hidden');
        document.getElementById('nav-tabs').classList.remove('hidden');
        document.getElementById('user-bar').classList.remove('hidden');
        document.getElementById('user-info').textContent = `${currentUser.username} (${currentUser.role})`;

        if (currentUser.role === 'admin') {
            document.getElementById('tab-admin').classList.remove('hidden');
        } else {
            document.getElementById('tab-admin').classList.add('hidden');
        }
        switchTab('tickets');
    } else {
        currentUser = null;
        document.getElementById('auth-section').classList.remove('hidden');
        document.getElementById('tickets-view').classList.add('hidden');
        document.getElementById('profile-view').classList.add('hidden');
        document.getElementById('admin-view').classList.add('hidden');
        document.getElementById('nav-tabs').classList.add('hidden');
        document.getElementById('user-bar').classList.add('hidden');
    }
}

document.getElementById('register-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await apiFetch('/api/register', {
        method: 'POST',
        body: JSON.stringify({
            username: document.getElementById('reg-username').value,
            password: document.getElementById('reg-password').value
        })
    });
    const data = await res.json();
    showAlert(res.ok ? data.message : data.error, res.ok ? 'success' : 'error');
    if (res.ok) e.target.reset();
});

document.getElementById('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await apiFetch('/api/login', {
        method: 'POST',
        body: JSON.stringify({
            username: document.getElementById('login-username').value,
            password: document.getElementById('login-password').value
        })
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
    await apiFetch('/api/logout', { method: 'POST' });
    showAlert('Wylogowano.', 'success');
    checkAuth();
});

document.getElementById('ticket-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await apiFetch('/api/tickets', {
        method: 'POST',
        body: JSON.stringify({
            title: document.getElementById('ticket-title').value,
            category: document.getElementById('ticket-category').value,
            priority: document.getElementById('ticket-priority').value,
            description: document.getElementById('ticket-desc').value
        })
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

['search-input', 'filter-status', 'filter-priority'].forEach(id => {
    document.getElementById(id).addEventListener('input', renderTickets);
});

async function loadTickets() {
    const res = await fetch('/api/tickets');
    if (!res.ok) return;
    allTickets = await res.json();

    document.getElementById('stat-total').textContent = allTickets.length;
    document.getElementById('stat-open').textContent = allTickets.filter(t => t.status === 'otwarte').length;
    document.getElementById('stat-progress').textContent = allTickets.filter(t => t.status === 'w trakcie').length;
    document.getElementById('stat-critical').textContent = allTickets.filter(t => t.priority === 'Krytyczny' && t.status !== 'zamknięte').length;

    renderTickets();
}

async function renderTickets() {
    const q = document.getElementById('search-input').value.toLowerCase();
    const st = document.getElementById('filter-status').value;
    const pr = document.getElementById('filter-priority').value;

    const filtered = allTickets.filter(t => {
        const matchText = t.title.toLowerCase().includes(q) || t.description.toLowerCase().includes(q) || t.author.toLowerCase().includes(q);
        const matchStatus = st === 'all' || t.status === st;
        const matchPrio = pr === 'all' || t.priority === pr;
        return matchText && matchStatus && matchPrio;
    });

    const list = document.getElementById('tickets-list');
    list.innerHTML = '';

    for (const t of filtered) {
        const card = document.createElement('div');
        card.className = 'card';

        const header = document.createElement('div');
        header.className = 'ticket-header';

        const h3 = document.createElement('h3');
        h3.textContent = `#${t.id} ${t.title}`;

        const badges = document.createElement('div');
        badges.className = 'badges';

        const stBadge = document.createElement('span');
        stBadge.className = `badge ${t.status === 'otwarte' ? 'badge-open' : t.status === 'w trakcie' ? 'badge-progress' : 'badge-closed'}`;
        stBadge.textContent = t.status;

        const prBadge = document.createElement('span');
        prBadge.className = `badge badge-prio-${t.priority}`;
        prBadge.textContent = t.priority;

        const catBadge = document.createElement('span');
        catBadge.className = 'badge badge-cat';
        catBadge.textContent = t.category;

        badges.append(stBadge, prBadge, catBadge);
        header.append(h3, badges);

        const meta = document.createElement('small');
        meta.style.color = '#94a3b8';
        meta.textContent = `Autor: ${t.author} | Utworzono: ${t.created_at}`;

        const desc = document.createElement('p');
        desc.textContent = t.description;

        card.append(header, meta, desc);

        const actions = document.createElement('div');
        actions.className = 'actions-row';

        if (t.status === 'otwarte' && (currentUser.id === t.user_id || currentUser.role === 'admin')) {
            const editBtn = document.createElement('button');
            editBtn.className = 'btn btn-outline btn-sm';
            editBtn.textContent = 'Edytuj';
            editBtn.addEventListener('click', () => openEditModal(t));
            actions.appendChild(editBtn);
        }

        if (t.status === 'otwarte' && currentUser.role === 'admin') {
            const progBtn = document.createElement('button');
            progBtn.className = 'btn btn-amber btn-sm';
            progBtn.textContent = 'Oznacz: W trakcie';
            progBtn.addEventListener('click', () => updateTicketStatus(t.id, 'progress'));
            actions.appendChild(progBtn);
        }

        if (t.status !== 'zamknięte' && (currentUser.id === t.user_id || currentUser.role === 'admin')) {
            const closeBtn = document.createElement('button');
            closeBtn.className = 'btn btn-danger btn-sm';
            closeBtn.textContent = 'Zamknij zgłoszenie';
            closeBtn.addEventListener('click', () => updateTicketStatus(t.id, 'close'));
            actions.appendChild(closeBtn);
        }

        if (actions.children.length > 0) card.appendChild(actions);

        const commentsBox = document.createElement('div');
        commentsBox.className = 'comments-box';

        const cRes = await fetch(`/api/tickets/${t.id}/comments`);
        const comments = cRes.ok ? await cRes.json() : [];

        comments.forEach(c => {
            const item = document.createElement('div');
            item.className = 'comment-item';
            item.textContent = `${c.author} (${c.author_role}): ${c.content}`;
            commentsBox.appendChild(item);
        });

        const form = document.createElement('form');
        form.className = 'comment-form';
        const input = document.createElement('input');
        input.placeholder = 'Napisz komentarz...';
        input.required = true;
        const btn = document.createElement('button');
        btn.type = 'submit';
        btn.className = 'btn btn-primary btn-sm';
        btn.textContent = 'Wyślij';

        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            const r = await apiFetch(`/api/tickets/${t.id}/comments`, {
                method: 'POST',
                body: JSON.stringify({ content: input.value })
            });
            const data = await r.json();
            showAlert(r.ok ? data.message : data.error, r.ok ? 'success' : 'error');
            if (r.ok) loadTickets();
        });

        form.append(input, btn);
        commentsBox.appendChild(form);
        card.appendChild(commentsBox);
        list.appendChild(card);
    }
}

async function updateTicketStatus(id, action) {
    const res = await apiFetch(`/api/tickets/${id}/${action}`, { method: 'PATCH' });
    const data = await res.json();
    showAlert(res.ok ? data.message : data.error, res.ok ? 'success' : 'error');
    if (res.ok) loadTickets();
}

function openEditModal(ticket) {
    document.getElementById('edit-id').value = ticket.id;
    document.getElementById('edit-title').value = ticket.title;
    document.getElementById('edit-priority').value = ticket.priority;
    document.getElementById('edit-desc').value = ticket.description;
    document.getElementById('edit-modal').classList.remove('hidden');
}

document.getElementById('close-modal-btn').addEventListener('click', () => {
    document.getElementById('edit-modal').classList.add('hidden');
});

document.getElementById('edit-ticket-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const id = document.getElementById('edit-id').value;
    const res = await apiFetch(`/api/tickets/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({
            title: document.getElementById('edit-title').value,
            priority: document.getElementById('edit-priority').value,
            description: document.getElementById('edit-desc').value
        })
    });
    const data = await res.json();
    showAlert(res.ok ? data.message : data.error, res.ok ? 'success' : 'error');
    if (res.ok) {
        document.getElementById('edit-modal').classList.add('hidden');
        loadTickets();
    }
});

document.getElementById('password-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await apiFetch('/api/profile/password', {
        method: 'PATCH',
        body: JSON.stringify({
            currentPassword: document.getElementById('old-password').value,
            newPassword: document.getElementById('new-password').value
        })
    });
    const data = await res.json();
    showAlert(res.ok ? data.message : data.error, res.ok ? 'success' : 'error');
    if (res.ok) e.target.reset();
});

async function loadAdminPanel() {
    const [uRes, lRes] = await Promise.all([
        fetch('/api/admin/users'),
        fetch('/api/admin/logs')
    ]);

    if (uRes.ok) {
        const users = await uRes.json();
        const tbody = document.getElementById('admin-users-body');
        tbody.innerHTML = '';
        users.forEach(u => {
            const tr = document.createElement('tr');
            const tdId = document.createElement('td'); tdId.textContent = u.id;
            const tdName = document.createElement('td'); tdName.textContent = u.username;
            const tdRole = document.createElement('td'); tdRole.textContent = u.role;
            const tdStatus = document.createElement('td'); tdStatus.textContent = u.is_active ? 'Aktywne' : 'Zablokowane';
            const tdAct = document.createElement('td');

            if (u.id !== currentUser.id) {
                const btn = document.createElement('button');
                btn.className = `btn btn-sm ${u.is_active ? 'btn-danger' : 'btn-success'}`;
                btn.textContent = u.is_active ? 'Zablokuj' : 'Odblokuj';
                btn.addEventListener('click', async () => {
                    const r = await apiFetch(`/api/admin/users/${u.id}/toggle`, { method: 'PATCH' });
                    const d = await r.json();
                    showAlert(r.ok ? d.message : d.error, r.ok ? 'success' : 'error');
                    if (r.ok) loadAdminPanel();
                });
                tdAct.appendChild(btn);
            }
            tr.append(tdId, tdName, tdRole, tdStatus, tdAct);
            tbody.appendChild(tr);
        });
    }

    if (lRes.ok) {
        const logs = await lRes.json();
        const tbody = document.getElementById('admin-logs-body');
        tbody.innerHTML = '';
        logs.forEach(l => {
            const tr = document.createElement('tr');
            const tdTime = document.createElement('td'); tdTime.textContent = l.created_at;
            const tdSev = document.createElement('td'); tdSev.textContent = l.severity; tdSev.className = `sev-${l.severity}`;
            const tdUser = document.createElement('td'); tdUser.textContent = l.username;
            const tdAct = document.createElement('td'); tdAct.textContent = l.action;
            const tdDet = document.createElement('td'); tdDet.textContent = l.details;
            const tdIp = document.createElement('td'); tdIp.textContent = l.ip;
            tr.append(tdTime, tdSev, tdUser, tdAct, tdDet, tdIp);
            tbody.appendChild(tr);
        });
    }
}

checkAuth();