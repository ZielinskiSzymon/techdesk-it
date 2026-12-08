let currentUser = null;
let csrfToken = '';
let allTickets = [];
let allKbArticles = [];
let allAssets = [];

const CANNED_RESPONSES = [
    'Przyjęto zgłoszenie. Rozpoczynamy diagnostykę usterki.',
    'Proszę o ponowne uruchomienie stanowiska i potwierdzenie, czy problem nadal występuje.',
    'Usterka została usunięta. Prosimy o weryfikację i ocenę obsługi.',
    'Sprzęt został przekazany do serwisu zastępczego.'
];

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
    ['tickets', 'assets', 'kb', 'profile', 'admin'].forEach(name => {
        document.getElementById(`tab-${name}`).classList.toggle('active', name === activeId);
        document.getElementById(`${name}-view`).classList.toggle('hidden', name !== activeId);
    });
    if (activeId === 'tickets') { loadAssetsDropdown(); loadTickets(); }
    if (activeId === 'assets') loadAssetsTable();
    if (activeId === 'kb') loadKb();
    if (activeId === 'admin') loadAdminPanel();
}

document.getElementById('tab-tickets').addEventListener('click', () => switchTab('tickets'));
document.getElementById('tab-assets').addEventListener('click', () => switchTab('assets'));
document.getElementById('tab-kb').addEventListener('click', () => switchTab('kb'));
document.getElementById('tab-profile').addEventListener('click', () => switchTab('profile'));
document.getElementById('tab-admin').addEventListener('click', () => switchTab('admin'));

// Powiadomienia
document.getElementById('notif-btn').addEventListener('click', () => {
    document.getElementById('notif-dropdown').classList.toggle('hidden');
});

document.getElementById('notif-read-btn').addEventListener('click', async () => {
    await apiFetch('/api/notifications/read-all', { method: 'PATCH' });
    loadNotifications();
});

async function loadNotifications() {
    const res = await fetch('/api/notifications');
    if (!res.ok) return;
    const notifs = await res.json();
    const unread = notifs.filter(n => !n.is_read).length;

    const badge = document.getElementById('notif-count');
    badge.textContent = unread;
    badge.classList.toggle('hidden', unread === 0);

    const list = document.getElementById('notif-list');
    list.innerHTML = '';
    if (notifs.length === 0) {
        const empty = document.createElement('div');
        empty.className = 'notif-item';
        empty.textContent = 'Brak powiadomień.';
        list.appendChild(empty);
        return;
    }
    notifs.forEach(n => {
        const item = document.createElement('div');
        item.className = `notif-item ${n.is_read ? '' : 'notif-unread'}`;
        item.textContent = n.message;
        list.appendChild(item);
    });
}

async function checkAuth() {
    await initCsrf();
    const res = await fetch('/api/me');
    if (res.ok) {
        currentUser = await res.json();
        document.getElementById('auth-section').classList.add('hidden');
        document.getElementById('nav-tabs').classList.remove('hidden');
        document.getElementById('user-bar').classList.remove('hidden');
        document.getElementById('user-info').textContent = `${currentUser.username} (${currentUser.role})`;

        const isAdmin = currentUser.role === 'admin';
        document.getElementById('tab-admin').classList.toggle('hidden', !isAdmin);
        document.getElementById('kb-admin-box').classList.toggle('hidden', !isAdmin);
        document.getElementById('asset-admin-box').classList.toggle('hidden', !isAdmin);
        document.getElementById('asset-action-th').classList.toggle('hidden', !isAdmin);

        loadNotifications();
        switchTab('tickets');
    } else {
        currentUser = null;
        document.getElementById('auth-section').classList.remove('hidden');
        ['tickets-view', 'assets-view', 'kb-view', 'profile-view', 'admin-view', 'nav-tabs', 'user-bar'].forEach(id => {
            document.getElementById(id).classList.add('hidden');
        });
    }
}

// Autoryzacja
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

// CMDB (Sprzęt)
async function loadAssetsDropdown() {
    const res = await fetch('/api/assets');
    if (!res.ok) return;
    allAssets = await res.json();
    const sel = document.getElementById('ticket-asset');
    sel.innerHTML = '<option value="">Powiązany sprzęt CMDB (opcjonalnie)...</option>';
    allAssets.forEach(a => {
        const opt = document.createElement('option');
        opt.value = a.id;
        opt.textContent = `${a.name} (${a.serial_number}) – ${a.location}`;
        sel.appendChild(opt);
    });
}

async function loadAssetsTable() {
    const res = await fetch('/api/assets');
    if (!res.ok) return;
    allAssets = await res.json();
    const tbody = document.getElementById('assets-body');
    tbody.innerHTML = '';
    const isAdmin = currentUser && currentUser.role === 'admin';

    allAssets.forEach(a => {
        const tr = document.createElement('tr');
        const tdId = document.createElement('td'); tdId.textContent = a.id;
        const tdName = document.createElement('td'); tdName.textContent = a.name;
        const tdType = document.createElement('td'); tdType.textContent = a.type;
        const tdSer = document.createElement('td'); tdSer.textContent = a.serial_number;
        const tdLoc = document.createElement('td'); tdLoc.textContent = a.location;
        const tdSt = document.createElement('td'); tdSt.textContent = a.status;
        tr.append(tdId, tdName, tdType, tdSer, tdLoc, tdSt);

        if (isAdmin) {
            const tdAct = document.createElement('td');
            const sel = document.createElement('select');
            sel.style.marginBottom = '0';
            sel.style.padding = '0.35rem';
            ['Sprawny', 'W serwisie', 'Wycofany'].forEach(st => {
                const o = document.createElement('option');
                o.value = st;
                o.textContent = st;
                if (st === a.status) o.selected = true;
                sel.appendChild(o);
            });
            sel.addEventListener('change', async () => {
                const r = await apiFetch(`/api/assets/${a.id}/status`, {
                    method: 'PATCH',
                    body: JSON.stringify({ status: sel.value })
                });
                const d = await r.json();
                showAlert(r.ok ? d.message : d.error, r.ok ? 'success' : 'error');
                if (r.ok) loadAssetsTable();
            });
            tdAct.appendChild(sel);
            tr.appendChild(tdAct);
        }
        tbody.appendChild(tr);
    });
}

document.getElementById('asset-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await apiFetch('/api/assets', {
        method: 'POST',
        body: JSON.stringify({
            name: document.getElementById('asset-name').value,
            type: document.getElementById('asset-type').value,
            serial_number: document.getElementById('asset-serial').value,
            location: document.getElementById('asset-location').value
        })
    });
    const data = await res.json();
    showAlert(res.ok ? data.message : data.error, res.ok ? 'success' : 'error');
    if (res.ok) {
        e.target.reset();
        loadAssetsTable();
    }
});

// Zgłoszenia
document.getElementById('ticket-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await apiFetch('/api/tickets', {
        method: 'POST',
        body: JSON.stringify({
            title: document.getElementById('ticket-title').value,
            category: document.getElementById('ticket-category').value,
            priority: document.getElementById('ticket-priority').value,
            asset_id: document.getElementById('ticket-asset').value || null,
            description: document.getElementById('ticket-desc').value
        })
    });
    const data = await res.json();
    if (res.ok) {
        showAlert(data.message, 'success');
        e.target.reset();
        loadTickets();
        loadNotifications();
    } else {
        showAlert(data.error, 'error');
    }
});

['search-input', 'filter-status', 'filter-priority'].forEach(id => {
    document.getElementById(id).addEventListener('input', renderTickets);
});

function formatSla(slaIso, status) {
    if (!slaIso || status === 'zamknięte') return null;
    const diffMs = new Date(slaIso).getTime() - Date.now();
    if (diffMs <= 0) return { text: 'PRZEKROCZONE SLA', late: true };
    const hrs = Math.floor(diffMs / 3600000);
    const mins = Math.floor((diffMs % 3600000) / 60000);
    return { text: `SLA: ${hrs}h ${mins}m`, late: false };
}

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
        const assetTxt = (t.asset_name || '').toLowerCase();
        const matchText = t.title.toLowerCase().includes(q) || t.description.toLowerCase().includes(q) || t.author.toLowerCase().includes(q) || assetTxt.includes(q);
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

        const slaInfo = formatSla(t.sla_due_at, t.status);
        if (slaInfo) {
            const slaBadge = document.createElement('span');
            slaBadge.className = `badge ${slaInfo.late ? 'badge-sla-late' : 'badge-sla-ok'}`;
            slaBadge.textContent = slaInfo.text;
            badges.appendChild(slaBadge);
        }

        header.append(h3, badges);

        const meta = document.createElement('small');
        meta.style.color = '#94a3b8';
        const assetPart = t.asset_name ? ` | Sprzęt: ${t.asset_name} (${t.asset_serial})` : '';
        meta.textContent = `Autor: ${t.author} | Opiekun: ${t.assignee_name || 'Nieprzypisano'}${assetPart} | Data: ${t.created_at}`;

        const desc = document.createElement('p');
        desc.textContent = t.description;

        card.append(header, meta, desc);

        // Akcje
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
            progBtn.textContent = 'Przyjmij (W trakcie)';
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

        if (currentUser.role === 'admin') {
            const delBtn = document.createElement('button');
            delBtn.className = 'btn btn-outline btn-sm';
            delBtn.style.color = '#f87171';
            delBtn.textContent = 'Usuń';
            delBtn.addEventListener('click', () => deleteTicket(t.id));
            actions.appendChild(delBtn);
        }

        if (actions.children.length > 0) card.appendChild(actions);

        // Ocena
        if (t.status === 'zamknięte') {
            const rBox = document.createElement('div');
            rBox.className = 'rating-box';
            if (t.rating) {
                rBox.textContent = `Ocena rozwiązania: ${'★'.repeat(t.rating)}${'☆'.repeat(5 - t.rating)} (${t.rating}/5)`;
            } else if (currentUser.id === t.user_id) {
                const label = document.createElement('span');
                label.textContent = 'Oceń obsługę: ';
                rBox.appendChild(label);
                for (let s = 1; s <= 5; s++) {
                    const sBtn = document.createElement('button');
                    sBtn.className = 'star-btn';
                    sBtn.textContent = `${s}★`;
                    sBtn.addEventListener('click', () => rateTicket(t.id, s));
                    rBox.appendChild(sBtn);
                }
            }
            if (rBox.childNodes.length > 0) card.appendChild(rBox);
        }

        // Komentarze
        const commentsBox = document.createElement('div');
        commentsBox.className = 'comments-box';

        const cRes = await fetch(`/api/tickets/${t.id}/comments`);
        const comments = cRes.ok ? await cRes.json() : [];

        comments.forEach(c => {
            const item = document.createElement('div');
            item.className = `comment-item ${c.is_internal ? 'comment-internal' : ''}`;
            const prefix = c.is_internal ? '[NOTATKA WEWNĘTRZNA] ' : '';
            item.textContent = `${prefix}${c.author} (${c.author_role}): ${c.content}`;
            commentsBox.appendChild(item);
        });

        const form = document.createElement('form');
        form.className = 'comment-form';
        const input = document.createElement('input');
        input.type = 'text';
        input.placeholder = 'Napisz komentarz...';
        input.required = true;
        form.appendChild(input);

        let internalCheckbox = null;
        if (currentUser.role === 'admin') {
            const canned = document.createElement('select');
            canned.className = 'canned-select';
            canned.innerHTML = '<option value="">Szablon...</option>';
            CANNED_RESPONSES.forEach(txt => {
                const o = document.createElement('option');
                o.value = txt;
                o.textContent = txt.slice(0, 28) + '...';
                canned.appendChild(o);
            });
            canned.addEventListener('change', () => {
                if (canned.value) { input.value = canned.value; canned.value = ''; }
            });
            form.appendChild(canned);

            const lbl = document.createElement('label');
            lbl.className = 'internal-check';
            internalCheckbox = document.createElement('input');
            internalCheckbox.type = 'checkbox';
            lbl.append(internalCheckbox, document.createTextNode('Wewnętrzna'));
            form.appendChild(lbl);
        }

        const btn = document.createElement('button');
        btn.type = 'submit';
        btn.className = 'btn btn-primary btn-sm';
        btn.textContent = 'Wyślij';
        form.appendChild(btn);

        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            const r = await apiFetch(`/api/tickets/${t.id}/comments`, {
                method: 'POST',
                body: JSON.stringify({
                    content: input.value,
                    isInternal: internalCheckbox ? internalCheckbox.checked : false
                })
            });
            const data = await r.json();
            showAlert(r.ok ? data.message : data.error, r.ok ? 'success' : 'error');
            if (r.ok) { loadTickets(); loadNotifications(); }
        });

        commentsBox.appendChild(form);
        card.appendChild(commentsBox);
        list.appendChild(card);
    }
}

async function updateTicketStatus(id, action) {
    const res = await apiFetch(`/api/tickets/${id}/${action}`, { method: 'PATCH' });
    const data = await res.json();
    showAlert(res.ok ? data.message : data.error, res.ok ? 'success' : 'error');
    if (res.ok) { loadTickets(); loadNotifications(); }
}

async function rateTicket(id, rating) {
    const res = await apiFetch(`/api/tickets/${id}/rate`, {
        method: 'POST',
        body: JSON.stringify({ rating })
    });
    const data = await res.json();
    showAlert(res.ok ? data.message : data.error, res.ok ? 'success' : 'error');
    if (res.ok) loadTickets();
}

async function deleteTicket(id) {
    if (!confirm(`Czy na pewno usunąć zgłoszenie #${id}?`)) return;
    const res = await apiFetch(`/api/tickets/${id}`, { method: 'DELETE' });
    const data = await res.json();
    showAlert(res.ok ? data.message : data.error, res.ok ? 'success' : 'error');
    if (res.ok) loadTickets();
}

// Modal edycji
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

// Baza Wiedzy
async function loadKb() {
    const res = await fetch('/api/kb');
    if (!res.ok) return;
    allKbArticles = await res.json();
    renderKb();
}

function renderKb() {
    const q = document.getElementById('kb-search').value.toLowerCase();
    const list = document.getElementById('kb-list');
    list.innerHTML = '';

    allKbArticles
        .filter(a => a.title.toLowerCase().includes(q) || a.content.toLowerCase().includes(q) || a.category.toLowerCase().includes(q))
        .forEach(a => {
            const box = document.createElement('div');
            box.className = 'kb-item';
            const h3 = document.createElement('h3');
            h3.textContent = `${a.title} `;
            const badge = document.createElement('span');
            badge.className = 'badge badge-cat';
            badge.textContent = a.category;
            h3.appendChild(badge);
            const p = document.createElement('p');
            p.textContent = a.content;
            const meta = document.createElement('small');
            meta.style.color = '#94a3b8';
            meta.textContent = `Autor: ${a.author} | ${a.created_at}`;
            box.append(h3, p, meta);
            list.appendChild(box);
        });
}

document.getElementById('kb-search').addEventListener('input', renderKb);

document.getElementById('kb-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await apiFetch('/api/kb', {
        method: 'POST',
        body: JSON.stringify({
            title: document.getElementById('kb-title').value,
            category: document.getElementById('kb-category').value,
            content: document.getElementById('kb-content').value
        })
    });
    const data = await res.json();
    showAlert(res.ok ? data.message : data.error, res.ok ? 'success' : 'error');
    if (res.ok) { e.target.reset(); loadKb(); }
});

// Profil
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

// Panel Admina
async function loadAdminPanel() {
    const [uRes, lRes, sRes] = await Promise.all([
        fetch('/api/admin/users'),
        fetch('/api/admin/logs'),
        fetch('/api/admin/stats')
    ]);

    if (sRes.ok) {
        const stats = await sRes.json();
        document.getElementById('admin-avg-rating').textContent = stats.avgRating.toFixed(1);
        document.getElementById('admin-rated-count').textContent = `Liczba ocen: ${stats.ratedCount}`;

        const chart = document.getElementById('admin-chart');
        chart.innerHTML = '';
        const max = Math.max(1, ...stats.byCategory.map(c => c.count));
        stats.byCategory.forEach(c => {
            const row = document.createElement('div');
            row.className = 'bar-row';
            const lbl = document.createElement('div');
            lbl.className = 'bar-label';
            lbl.textContent = `${c.category}: ${c.count}`;
            const track = document.createElement('div');
            track.className = 'bar-track';
            const fill = document.createElement('div');
            fill.className = 'bar-fill';
            fill.style.width = `${(c.count / max) * 100}%`;
            track.appendChild(fill);
            row.append(lbl, track);
            chart.appendChild(row);
        });
    }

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
                const roleBtn = document.createElement('button');
                roleBtn.className = 'btn btn-outline btn-sm';
                roleBtn.style.marginRight = '0.4rem';
                roleBtn.textContent = u.role === 'admin' ? 'Odbierz admina' : 'Nadaj admina';
                roleBtn.addEventListener('click', async () => {
                    const r = await apiFetch(`/api/admin/users/${u.id}/role`, { method: 'PATCH' });
                    const d = await r.json();
                    showAlert(r.ok ? d.message : d.error, r.ok ? 'success' : 'error');
                    if (r.ok) loadAdminPanel();
                });

                const toggleBtn = document.createElement('button');
                toggleBtn.className = `btn btn-sm ${u.is_active ? 'btn-danger' : 'btn-success'}`;
                toggleBtn.textContent = u.is_active ? 'Zablokuj' : 'Odblokuj';
                toggleBtn.addEventListener('click', async () => {
                    const r = await apiFetch(`/api/admin/users/${u.id}/toggle`, { method: 'PATCH' });
                    const d = await r.json();
                    showAlert(r.ok ? d.message : d.error, r.ok ? 'success' : 'error');
                    if (r.ok) loadAdminPanel();
                });

                tdAct.append(roleBtn, toggleBtn);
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