const peersEl = document.getElementById("peers");
const messagesEl = document.getElementById("messages");
const statusEl = document.getElementById("status");
const toUserEl = document.getElementById("toUser");
const textEl = document.getElementById("text");
const filePathEl = document.getElementById("filePath");
const sendBtn = document.getElementById("sendBtn");

let activeConversation = "";

async function fetchJSON(url, options = {}) {
  const res = await fetch(url, options);
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error || body.message || res.statusText);
  return body;
}

async function loadServiceStatus() {
  const svc = await fetchJSON('/ui/status');
  if (svc.status !== "active") {
    sendBtn.disabled = true;
    peersEl.innerHTML = "";
    messagesEl.innerHTML = "<p>Service is running but requires config to be active.</p>";
    statusEl.textContent = svc.message || "requires config to be active";
    return false;
  }
  sendBtn.disabled = false;
  return true;
}

async function loadPeers() {
  const peers = await fetchJSON('/ui/peers');
  peersEl.innerHTML = "";
  peers.forEach((p) => {
    const div = document.createElement("div");
    div.className = "peer";
    div.innerHTML = `<strong>${p.user}</strong> ${p.trusted ? "(trusted)" : ""}<small>${p.ip} • ${p.fingerprint}</small>`;
    div.onclick = () => {
      toUserEl.value = p.user;
      loadConversationForUser(p.user);
    };
    peersEl.appendChild(div);
  });
}

async function loadConversationForUser(user) {
  const convs = await fetchJSON('/ui/conversations');
  const conv = convs.find((c) => c.peer_user === user);
  if (!conv) {
    activeConversation = "";
    messagesEl.innerHTML = "<p>No conversation yet.</p>";
    return;
  }
  activeConversation = conv.conversation_id;
  loadMessages();
}

async function loadMessages() {
  if (!activeConversation) return;
  const msgs = await fetchJSON(`/ui/messages?conversation_id=${encodeURIComponent(activeConversation)}`);
  messagesEl.innerHTML = "";
  msgs.forEach((m) => {
    const div = document.createElement("div");
    div.className = "msg";
    const when = new Date(m.ts * 1000).toLocaleString();
    if (m.kind === "file") {
      div.innerHTML = `<div class="meta">${m.from} → ${m.to} • ${when}</div><div>[file] ${m.file_name} (${m.file_size} bytes) <button class="file-btn" data-id="${m.id}">Open</button></div>`;
    } else {
      div.innerHTML = `<div class="meta">${m.from} → ${m.to} • ${when}</div><div>${m.text || ""}</div>`;
    }
    messagesEl.appendChild(div);
  });

  messagesEl.querySelectorAll(".file-btn").forEach((btn) => {
    btn.onclick = async () => {
      try {
        await fetchJSON('/ui/open', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ id: btn.dataset.id })
        });
        statusEl.textContent = "Opened file.";
      } catch (e) {
        statusEl.textContent = e.message;
      }
    };
  });
  messagesEl.scrollTop = messagesEl.scrollHeight;
}

sendBtn.onclick = async () => {
  if (sendBtn.disabled) return;
  statusEl.textContent = "Sending...";
  try {
    await fetchJSON('/ui/send', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        to_user: toUserEl.value.trim(),
        text: textEl.value,
        file_path: filePathEl.value.trim(),
      })
    });
    statusEl.textContent = "Sent.";
    textEl.value = "";
    filePathEl.value = "";
    await loadPeers();
    await loadConversationForUser(toUserEl.value.trim());
  } catch (e) {
    statusEl.textContent = e.message;
  }
};

async function refresh() {
  try {
    const active = await loadServiceStatus();
    if (!active) return;
    await loadPeers();
    if (toUserEl.value.trim()) {
      await loadConversationForUser(toUserEl.value.trim());
    }
  } catch (e) {
    statusEl.textContent = e.message;
  }
}

setInterval(refresh, 4000);
refresh();
