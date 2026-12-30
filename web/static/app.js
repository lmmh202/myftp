// Session page: polls the sandbox listing and shows previews as plain text only.
"use strict";

const base = location.pathname.replace(/\/+$/, "");
const $ = (id) => document.getElementById(id);
let timer = null;
let lastBody = "";
let lastPeople = "";

function formatSize(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(2)} MB`;
}

function formatAge(s) {
  if (s < 60) return "방금";
  if (s < 60 * 60) return `${Math.floor(s / 60)}분`;
  if (s < 24 * 60 * 60) return `${Math.floor(s / (60 * 60))}시간`;
  return `${Math.floor(s / (24 * 60 * 60))}일`;
}

function setStatus(text, cls) {
  const el = $("status");
  el.textContent = text;
  el.className = `pill ${cls}`;
}

// Who logged in, and who is online. The list is missing once the session has ended.
function renderPeople(data) {
  if (data.user) $("owner").textContent = `${data.user}의 세션`;
  $("online").hidden = !data.online;
  const people = (data.online || []).map((p) => ({
    name: p.name, me: p.me, note: (p.me ? "나, " : "") + formatAge(p.seconds),
  }));
  const text = JSON.stringify(people);
  if (text === lastPeople) return;
  lastPeople = text;

  $("online-count").textContent = `${people.length}명`;
  $("people").replaceChildren(...people.map((p) => {
    const li = document.createElement("li");
    li.className = p.me ? "me" : "";
    const name = document.createElement("strong");
    name.textContent = p.name;
    const note = document.createElement("span");
    note.className = "muted";
    note.textContent = p.note;
    li.append(name, " ", note);
    return li;
  }));
}

async function preview(entry) {
  const res = await fetch(`${entry.url}?preview=1`, { cache: "no-store" });
  $("preview").hidden = false;
  $("preview-name").textContent = entry.path;
  if (!res.ok) {
    $("preview-body").textContent = "파일을 읽을 수 없습니다.";
    $("preview-note").hidden = true;
    return;
  }
  const bytes = new Uint8Array(await res.arrayBuffer());
  const binary = bytes.some((b) => b === 0);
  $("preview-body").textContent = binary
    ? "바이너리 파일이라 미리볼 수 없습니다. 다운로드해 확인하세요."
    : new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  $("preview-note").hidden = res.headers.get("X-Truncated") !== "1";
  $("preview").scrollIntoView({ behavior: "smooth", block: "nearest" });
}

function render(data) {
  const body = JSON.stringify(data.entries);
  const pct = Math.min(100, (data.used / data.quota) * 100);
  $("bar-fill").style.width = `${pct}%`;
  $("usage-text").textContent =
    `${formatSize(data.used)} / ${formatSize(data.quota)} 사용, 항목 ${data.entries.length} / ${data.maxEntries}`;
  if (body === lastBody) return;
  lastBody = body;

  const tbody = $("files");
  tbody.replaceChildren();
  for (const e of data.entries) {
    const tr = document.createElement("tr");
    const depth = e.path.split("/").length - 1;
    const name = document.createElement("td");
    name.className = e.dir ? "name dir" : "name";
    name.style.paddingLeft = `${0.75 + depth * 1.25}rem`;
    name.textContent = e.path.split("/").pop() + (e.dir ? "/" : "");

    const size = document.createElement("td");
    size.className = "num";
    size.textContent = e.dir ? "" : formatSize(e.size);

    const time = document.createElement("td");
    time.className = "muted";
    time.textContent = new Date(e.mtime * 1000).toLocaleString();

    const actions = document.createElement("td");
    actions.className = "actions";
    if (!e.dir) {
      const view = document.createElement("button");
      view.type = "button";
      view.textContent = "미리보기";
      view.addEventListener("click", () => preview(e));
      const down = document.createElement("a");
      down.href = e.url;
      down.textContent = "다운로드";
      down.rel = "noreferrer";
      actions.append(view, down);
    }
    tr.append(name, size, time, actions);
    tbody.append(tr);
  }
  $("empty").hidden = data.entries.length > 0;
}

async function poll() {
  try {
    const res = await fetch(`${base}/files`, { cache: "no-store" });
    if (res.status === 404) {
      setStatus("삭제됨", "ended");
      $("hint").textContent = "이 세션 공간은 삭제되었습니다. 다시 접속하면 새 링크를 받습니다.";
      $("files").replaceChildren();
      $("empty").hidden = true;
      $("online").hidden = true;
      clearInterval(timer);
      return;
    }
    const data = await res.json();
    render(data);
    renderPeople(data);
    if (data.active) {
      setStatus("● 실시간", "live");
    } else {
      const at = new Date(data.expiresAt * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      setStatus(`세션 종료됨 · ${at}에 삭제`, "ended");
      $("hint").textContent = "FTP 접속이 끝났습니다. 삭제 전까지는 파일을 보고 내려받을 수 있습니다.";
    }
  } catch {
    setStatus("연결 끊김, 재시도 중", "ended");
  }
}

$("preview-close").addEventListener("click", () => { $("preview").hidden = true; });
poll();
timer = setInterval(poll, 2000);
