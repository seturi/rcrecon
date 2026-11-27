"use strict";
/* rcrecon 조사 화면 2판. 모든 값은 textContent 로만 그린다(innerHTML 사용 금지). 외부 자원 없음. */

// ------------------------------------------------------------------ 기본 도구
const S = {
  token: "", cases: [], workspace: "", caseId: "", c: null, stage: 1, adapters: null, form: {}, devices: null,
  products: null, prodSel: { 3: "", 4: "" }, plans: {}, results: {}, idx: {}, sel: null, rc: {}, tz: "UTC",
  viewMode: window.innerWidth > 720 ? "split" : "raw", job: null, hideCache: true, onlyRc: false, treeQ: "",
  evFilter: { device: "", event: "", q: "", from: "", to: "", offset: 0 }, openRows: {},
};
const $ = (s, r) => (r || document).querySelector(s);

// 화면 밝기: 시스템 설정을 따르거나 밝게·어둡게 고정한다. 선택은 이 브라우저에만 기억한다
function savedTheme() { try { return localStorage.getItem("rcrecon.theme") || "system"; } catch (e) { return "system"; } }
function applyTheme(t) {
  if (t === "light" || t === "dark") document.documentElement.dataset.theme = t;
  else delete document.documentElement.dataset.theme;
}
applyTheme(savedTheme());
// 다크 모드 스위치: 저장한 선택이 없으면 시스템 설정을 따르고, 누르면 밝게·어둡게가 번갈아 바뀐다
function isDark() {
  const t = savedTheme();
  return t === "dark" || (t === "system" && window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
}
function themeControl() {
  const btn = h("button", { class: "switch", type: "button", role: "switch", id: "theme-switch",
    "aria-checked": isDark() ? "true" : "false", title: "다크 모드 켜기·끄기",
    onclick: () => {
      const next = isDark() ? "light" : "dark";
      try { localStorage.setItem("rcrecon.theme", next); } catch (err) { /* 저장소가 막혀도 이번 화면에는 적용한다 */ }
      applyTheme(next);
      btn.setAttribute("aria-checked", next === "dark" ? "true" : "false");
    } }, h("span", { class: "switch-track", "aria-hidden": "true" }, h("span", { class: "switch-thumb" })), h("span", { class: "switch-label" }, "다크 모드"));
  return btn;
}

// 배열도 받는 append(배열을 그대로 문자열로 바꾸는 사고를 막는다)
Element.prototype.append = function (...k) { add(this, k); };
function add(e, kids) {
  for (const k of kids.flat(Infinity)) {
    if (k === null || k === undefined || k === false) continue;
    e.appendChild(k.nodeType ? k : document.createTextNode(String(k)));
  }
  return e;
}
function h(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") e.className = v;
    else if (k === "text") e.textContent = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (k === "style") { for (const d of String(v).split(";")) { const i = d.indexOf(":"); if (i > 0) e.style.setProperty(d.slice(0, i).trim(), d.slice(i + 1).trim()); } }
    else if (k === "dataset") Object.assign(e.dataset, v);
    else if (k === "colspan") e.colSpan = v;
    else if (["value", "checked", "disabled", "title", "type", "placeholder", "href", "download", "selected", "name", "open"].includes(k)) e[k] = v;
    else e.setAttribute(k, v);
  }
  // 클릭으로 여는 표 행은 키보드로도 연다(Tab 으로 가고 Enter·Space 로 실행)
  if (tag === "tr" && /\bclickable\b/.test(e.className) && props && props.onclick) {
    e.tabIndex = 0;
    e.addEventListener("keydown", (ev) => {
      if (ev.target !== e) return;
      if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); e.click(); }
    });
  }
  return add(e, kids);
}
const mono = (t) => h("span", { class: "mono" }, t);
// 긴 값(경로·ID)은 한 줄로 줄이고 전체 값은 마우스 올림(title)으로 보인다
const cut = (t, cls) => { t = t == null ? "" : String(t); return h("span", { class: "mono cut" + (cls ? " " + cls : ""), title: t }, t); };
const tsEl = (t) => h("span", { class: "mono nw" }, t);
const clear = (e) => { while (e.firstChild) e.removeChild(e.firstChild); return e; };

async function api(path, body) {
  const opt = { headers: { "X-Token": S.token } };
  if (body !== undefined) { opt.method = "POST"; opt.body = JSON.stringify(body); opt.headers["Content-Type"] = "application/json"; }
  const r = await fetch(path, opt);
  let d = null;
  const ct = r.headers.get("Content-Type") || "";
  if (ct.includes("json")) d = await r.json();
  if (!r.ok) throw new Error((d && d.error) || ("HTTP " + r.status));
  return d !== null ? d : r;
}
function toast(msg, err) {
  const t = h("div", { class: "toast" + (err ? " err" : ""), role: "status" }, msg);
  document.body.append(t);
  setTimeout(() => t.remove(), err ? 7000 : 3000);
}
async function guard(fn) { try { return await fn(); } catch (e) { toast(e.message || String(e), true); return undefined; } }

// ------------------------------------------------------------------ 용어 풀이, 표시 값
const GLOSS = {
  "증거 수준": "원격 제어에 관해 주장할 수 있는 사실을 6단계로 나눈 것입니다. 숫자가 클수록 더 구체적인 사실입니다.\n0 계정·기기의 존재: PC와 휴대폰에 같은 계정으로 로그인하였다.\n1 원격 제어가 가능한 상태: PC에서 원격 제어를 허용하였고 휴대폰과 연동되어 있었다.\n2 특정 세션에서 원격 제어 사용: 어느 세션에 원격 입력이 있었다.\n3 각 프롬프트 또는 승인의 로컬·원격 구별: 프롬프트마다 PC 입력인지 원격 입력인지 가린다.\n4 입력으로 실행된 행위: 원격 입력이 PC에서 실행한 작업(예: 폴더 삭제)을 잇는다. 수준 3 결과가 있어야 성립한다.\n5 입력한 원격 기기의 특정: 원격 입력을 보낸 기기가 압수한 휴대폰임을 밝힌다.",
  "직접 근거": "기록 자체가 원격 입력임을 밝히는 근거입니다. 예를 들어 세션을 시작한 쪽이 원격 휴대폰으로 적힌 줄이 여기에 해당합니다.",
  "교차기기 근거": "PC 기록과 휴대폰 기록이 같은 ID나 시각으로 이어져 입력의 출처를 보여 주는 근거입니다. 두 기기의 증거가 모두 있어야 쓸 수 있습니다.",
  "정황": "그것만으로는 결론을 내릴 수 없어 다른 근거와 함께 쓰는 간접 근거입니다. 예를 들어 휴대폰 쪽 클라이언트 ID가 없는 경우입니다.",
  "후보 지표": "기록에서 관찰했지만 의미를 아직 검증하지 못한 지표입니다. 이 지표만으로는 결론을 내리지 않습니다.",
  "PC 단독 판정": "휴대폰 증거 없이 PC 기록만으로 내린 판정입니다. 교차 판정과 비교하면 PC 증거만으로 어디까지 알 수 있는지 확인할 수 있습니다.",
  "확정 정도": "서로 독립된 원본 2개 이상이 같은 결론을 가리키면 '확정', 원본이 1개뿐이면 '후보', 원본끼리 어긋나면 '충돌'입니다.",
  "보낸 기기": "원격 입력을 보낸 기기를 특정할 수 있을 때만 기기를 적습니다. 'Android' 같은 값은 원격 클라이언트의 종류일 뿐 특정 기기가 아닙니다. 특정하지 못하면 '기기 미확인'으로 표시합니다.",
};
// 도움말: 칸이 넘치는 부분을 잘라도 가려지지 않도록 화면 기준 위치(fixed)로 띄우고, 화면 밖으로 나가면 안쪽으로 옮긴다
function placeTip(wrap) {
  const btn = wrap.firstChild, box = wrap.lastChild;
  box.style.left = "0px"; box.style.top = "0px";
  const b = btn.getBoundingClientRect(), w = box.offsetWidth, hgt = box.offsetHeight, m = 8;
  let left = Math.min(Math.max(m, b.left), window.innerWidth - w - m);
  let top = b.bottom + 6;
  if (top + hgt > window.innerHeight - m) top = Math.max(m, b.top - hgt - 6);   // 아래 공간이 모자라면 위로
  box.style.left = left + "px"; box.style.top = top + "px";
}
function tip(term, text) {
  const wrap = h("span", { class: "tip" }, h("button", { type: "button", "aria-label": term + " 풀이" }, "ⓘ"), h("span", { role: "tooltip" }, text || GLOSS[term] || ""));
  const show = () => { wrap.classList.add("show"); placeTip(wrap); };
  const hide = () => wrap.classList.remove("show");
  wrap.addEventListener("mouseenter", show); wrap.addEventListener("mouseleave", hide);
  wrap.addEventListener("focusin", show); wrap.addEventListener("focusout", hide);
  return wrap;
}
function term(t) { return h("span", null, t, tip(t)); }
const SRC = { remote: "원격", local: "PC", system: "시스템", undetermined: "판정 불가", conflict: "모순" };
const chipSrc = (s) => h("span", { class: "chip " + (SRC[s] ? s : "undetermined") }, SRC[s] || s || "-");
const devName = (d) => ({ W: "데스크톱", A: "휴대폰" }[d] || d || "-");
const devChip = (d) => h("span", { class: "dev " + d }, devName(d));
// 판정의 기기 칸: PC 면 W, 원격이면 귀속이 있을 때만 A, 귀속이 없으면 '기기 미확인'
const UNIT_TXT = { prompt: "프롬프트 단위", connection: "연결 단위", session: "세션 단위(보조)" };
function verdictDev(x) {
  const at = x.attribution || {};
  if (x.source === "local" || x.device === "W") return devChip("W");
  if (x.source === "remote") {
    if (x.device === "A" && at.device) return h("span", null, devChip("A"), h("div", { class: "muted small" }, "근거: " + (UNIT_TXT[at.unit] || at.unit || "-")), x.device_type ? h("div", { class: "muted small" }, "종류: " + x.device_type) : null);
    return h("span", null, h("span", { class: "dev U" }, "기기 미확인"), x.device_type ? h("div", { class: "muted small" }, "종류: " + x.device_type) : null);
  }
  return "-";
}
const AGREE = { confirmed: ["확정", "ok"], single: ["후보", "cand"], conflict: ["충돌", "conflict"] };
const chipAgree = (a) => AGREE[a] ? h("span", { class: "chip " + AGREE[a][1] }, AGREE[a][0]) : "-";
// 승인 칸 기기: W(PC) / 원격(원격 승인, 기기 미상) / 미상(기록 없음). 'A' 는 나오지 않는다
const apprChip = (d) => d === "W" ? devChip("W") : h("span", { class: "dev U", title: d === "원격" ? "원격에서 승인했지만 어느 기기인지는 알 수 없습니다" : d === "미상" ? "승인한 기기를 알려 주는 기록이 없습니다" : "" }, d);
const ST_KO = { established: "입증", partial: "일부", not_established: "없음" };
const MODE_TXT = {
  host_only: ["PC만", "PC 증거만 있어 PC 기록으로 알 수 있는 데까지 분석했습니다. 휴대폰 기록이 필요한 교차기기 근거는 없습니다."],
  mobile_only: ["휴대폰만", "휴대폰 증거만 있어 휴대폰이 제어한 PC, 세션, 활동 구간을 정리했습니다. 프롬프트 내용과 PC에서 실행된 작업은 알 수 없습니다."],
  cross: ["교차", "PC와 휴대폰 증거가 모두 있어 두 기기의 기록을 맞춰 보며 판정하고 교차분석을 더했습니다."],
};
const STAGE_TXT = { confirmed: "확인", partial: "부분", not_applicable: "해당 없음", absent: "없음", unknown: "알 수 없음", none: "없음" };
const fmtBytes = (n) => n == null ? "-" : n < 1024 ? n + " B" : n < 1 << 20 ? (n / 1024).toFixed(1) + " KB" : n < 2 ** 30 ? (n / 1048576).toFixed(1) + " MB" : (n / 2 ** 30).toFixed(2) + " GB";
const pad = (n, l = 2) => String(n).padStart(l, "0");
function fmtTs(ts) {
  if (!ts) return "-";
  const d = new Date(ts);
  if (isNaN(d)) return ts;
  const t = S.tz === "KST" ? new Date(d.getTime() + 9 * 3600e3) : d;
  return `${t.getUTCFullYear()}-${pad(t.getUTCMonth() + 1)}-${pad(t.getUTCDate())} ${pad(t.getUTCHours())}:${pad(t.getUTCMinutes())}:${pad(t.getUTCSeconds())}.${pad(t.getUTCMilliseconds(), 3)}`;
}
const tzLabel = () => S.tz === "KST" ? "KST(+09:00)" : "UTC";

// ------------------------------------------------------------------ 대화상자
function modal(title, body, buttons, wide) {
  const root = $("#modal-root");
  // 닫으면 대화상자를 연 요소로 포커스를 돌려준다. 팝업 안에서 다음 팝업을 열면 처음 연 요소를 그대로 기억한다
  const act = document.activeElement;
  const opener = act && !act.closest(".modal") ? act : (modal.opener || null);
  modal.opener = opener;
  const close = () => { clear(root); if (opener && opener.isConnected && opener.focus) opener.focus(); };
  const foot = h("footer", null);
  for (const b of buttons || [{ text: "닫기" }]) {
    foot.append(h("button", {
      class: "btn" + (b.primary ? " primary" : ""), type: "button",
      onclick: async () => { const r = b.onclick ? await b.onclick() : undefined; if (r !== false) close(); },
    }, b.text));
  }
  const box = h("div", { class: "modal-box" + (wide ? " wide" : ""), role: "dialog", "aria-modal": "true", "aria-label": title },
    h("header", null, title, h("button", { class: "btn", type: "button", onclick: close }, "닫기")), h("div", { class: "body" }, body), foot);
  // Escape 로 닫고, Tab 은 대화상자 안에서만 돈다
  box.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") { ev.preventDefault(); close(); return; }
    if (ev.key !== "Tab") return;
    const fs = [...box.querySelectorAll('button:not([disabled]),input:not([disabled]),select:not([disabled]),[tabindex="0"]')].filter((x) => x.offsetParent !== null);
    if (!fs.length) return;
    const first = fs[0], last = fs[fs.length - 1];
    if (ev.shiftKey && document.activeElement === first) { ev.preventDefault(); last.focus(); }
    else if (!ev.shiftKey && document.activeElement === last) { ev.preventDefault(); first.focus(); }
  });
  clear(root).append(h("div", { class: "modal" }, box));
  const f = box.querySelector("input,button.primary") || box.querySelector("button"); if (f) f.focus();
  return close;
}
function confirmBox(title, text, okText) {
  return new Promise((res) => {
    let done = false;
    modal(title, h("p", null, text), [
      { text: "취소", onclick: () => { if (!done) { done = true; res(false); } } },
      { text: okText || "확인", primary: true, onclick: () => { done = true; res(true); } }]);
  });
}

// files: 파일을 보인다. both: 파일도 고르고 폴더도 고른다(휴대폰 기존 수집본: 폴더 또는 tar 파일)
// Windows 기본 열기 창(서버가 같은 PC 에서 띄움). 지원하지 않거나 실패하면 예전 폴더 목록 창으로 대신한다
let picking = false;
async function nativePick(kind, start, title, filters, onPick, fallback) {
  if (picking) return;
  picking = true;
  try {
    const r = await api("/api/pick", { kind, start: start || "", title, filters: filters || [] });
    if (!r.supported) { if (fallback) fallback(); return; }
    if (r.path) onPick(r.path);
  } catch (e) {
    toast((e.message || String(e)) + " 목록 창으로 대신 엽니다.", true);
    if (fallback) fallback();
  } finally { picking = false; }
}
function browseDialog(files, start, onPick, both) {
  let cur = start || "";
  const list = h("div", { class: "browse-list" });
  const pathIn = h("input", { type: "text", class: "txt", value: cur, "aria-label": "경로" });
  let selectedFile = "";
  async function go(p) {
    const d = await guard(() => api("/api/browse", { path: p, files }));
    if (!d) return;
    cur = d.path; pathIn.value = cur; selectedFile = "";
    clear(list);
    if (d.parent !== null && d.path) list.append(h("button", { type: "button", onclick: () => go(d.parent) }, h("span", null, "상위 폴더로"), h("span")));
    for (const e of d.entries) {
      list.append(h("button", {
        type: "button", onclick: () => { if (e.is_dir) go(e.path); else { onPick(e.path); $("#modal-root").replaceChildren(); } },
      }, h("span", { class: "mono" }, e.name), h("span", { class: "muted small" }, e.is_dir ? "폴더" : fmtBytes(e.size))));
    }
    if (d.truncated) list.append(h("div", { class: "muted" }, "항목이 많아 앞부분만 표시합니다."));
  }
  modal(both ? "폴더 또는 파일 찾아보기" : files ? "파일 찾아보기" : "폴더 찾아보기", h("div", null,
    h("div", { class: "field" }, pathIn, h("button", { class: "btn", type: "button", onclick: () => go(pathIn.value) }, "이동")),
    list, h("p", { class: "muted small" }, both ? "파일(tar)을 누르면 바로 선택되고, 폴더는 들어간 뒤 '이 폴더 선택'을 누르세요."
      : files ? "파일을 누르면 선택됩니다." : "폴더로 들어간 뒤 '이 폴더 선택'을 누르세요.")),
    files && !both ? [{ text: "닫기" }] : [{ text: "취소" }, { text: "이 폴더 선택", primary: true, onclick: () => { if (!cur) { toast("드라이브를 먼저 여세요", true); return false; } onPick(cur); } }], true);
  go(cur);
}

// ------------------------------------------------------------------ 작업(job) 표시줄
let pollTimer = null;
function trackJob(jobId, label, onDone) {
  S.job = { id: jobId, label, since: 0, log: [], status: "running", progress: { done: 0, total: 0, current: "" }, showLog: true };
  renderJob();
  clearTimeout(pollTimer);
  const tick = async () => {
    const j = S.job;
    if (!j || j.id !== jobId) return;
    try {
      const d = await api(`/api/jobs/${jobId}?since=${j.since}`);
      j.since = d.log_total; j.log.push(...d.log); j.status = d.status; j.progress = d.progress; j.error = d.error; j.result = d.result;
      renderJob();
      if (d.status === "running") { pollTimer = setTimeout(tick, 700); return; }
      if (d.status === "done" && onDone) await onDone(d);
      await reloadCase();
    } catch (e) { toast(e.message, true); }
  };
  tick();
}
function renderJob() {
  const box = $("#jobbar");
  if (!box) return;
  const j = S.job;
  box.hidden = !j;
  if (!j) return;
  const p = j.progress || {};
  const pct = p.total ? Math.min(100, Math.round(100 * p.done / p.total)) : 0;
  const stat = { running: "실행 중", done: "완료", error: "오류", cancelled: "취소됨" }[j.status] || j.status;
  clear(box).append(
    h("div", { class: "row" }, h("strong", null, j.label), h("span", { class: "chip " + (j.status === "error" ? "conflict" : j.status === "done" ? "ok" : "undetermined") }, stat),
      h("div", { class: "progress" + (j.status === "running" && !p.total ? " indet" : ""), role: "progressbar", "aria-valuenow": pct }, h("i", { style: p.total || j.status !== "running" ? `width:${j.status === "running" ? pct : 100}%` : "" })),
      h("span", { class: "muted small" }, p.total ? (j.label.includes("해시") || j.label.includes("SHA") ? `${fmtBytes(p.done)} / ${fmtBytes(p.total)}` : `${p.done} / ${p.total}`) + (p.current ? " " + p.current : "") : ""),
      j.status === "running" ? h("button", { class: "btn", type: "button", onclick: () => guard(() => api(`/api/jobs/${j.id}/cancel`, {})) }, "취소") : h("button", { class: "btn", type: "button", onclick: () => { S.job = null; renderJob(); } }, "닫기"),
      h("button", { class: "btn", type: "button", onclick: () => { j.showLog = !j.showLog; renderJob(); } }, j.showLog ? "로그 접기" : "로그 보기")),
    j.error ? h("div", { class: "warn" }, j.error) : null,
    j.showLog ? (() => { const l = h("pre", { class: "log" }, j.log.join("\n")); setTimeout(() => { l.scrollTop = l.scrollHeight; }); return l; })() : null);
}

// ------------------------------------------------------------------ 사건 상태
async function loadCases() {
  const d = await api("/api/cases");
  S.cases = d.cases; S.workspace = d.workspace;
}
async function reloadCase() {
  if (!S.caseId) { render(); return; }
  S.c = await api("/api/case/" + encodeURIComponent(S.caseId));
  render();
  if (S.c.running && (!S.job || S.job.status !== "running")) trackJob(S.c.running, "작업 진행 중");
}
async function selectCase(id) {
  S.caseId = id; S.c = null; S.plans = {}; S.results = {}; S.idx = {}; S.rc = {}; S.sel = null; S.prodSel = { 3: "", 4: "" }; S.products = null;
  if (id) await guard(reloadCase); else render();
}
const evs = () => (S.c ? S.c.case.evidence.filter((e) => !e.removed) : []);
const evOf = (p) => evs().filter((e) => e.platform === p);
const prodsAnalyzed = (key) => S.c ? Object.entries(S.c.analysis).filter(([, a]) => a[key]).map(([p]) => p) : [];
const PNAME = { claude: "Claude", codex: "Codex" };
// 제품 로고와 이름
const plogo = (p, cls) => PNAME[p] ? h("span", { class: "plogo " + p + (cls ? " " + cls : ""), role: "img", "aria-label": PNAME[p] }) : null;
const pname = (p, strong) => h("span", { class: "pname " + (PNAME[p] ? p : "") }, plogo(p), strong ? h("strong", null, PNAME[p] || p) : (PNAME[p] || p));

// ------------------------------------------------------------------ 화면 뼈대
function renderTop() {
  const top = $("#top");
  const sel = h("select", { class: "sel", id: "case-sel", onchange: (e) => selectCase(e.target.value) },
    h("option", { value: "" }, "사건 선택…"), S.cases.map((c) => h("option", { value: c.case_id, selected: c.case_id === S.caseId }, c.case_id + (c.title ? " · " + c.title : ""))));
  const exam = h("input", {
    type: "text", class: "txt", id: "examiner", value: S.c ? S.c.case.examiner || "" : "", disabled: !S.caseId,
    onchange: (e) => guard(async () => { await api(`/api/case/${S.caseId}/examiner`, { name: e.target.value }); toast("조사자를 저장했습니다"); }),
  });
  const names = STEP_NAMES;
  const st = S.c ? S.c.stages : {};
  clear(top).append(
    h("div", { class: "bar" }, h("span", { class: "brand" }, "rcrecon"), h("label", { for: "case-sel", class: "muted small" }, "사건"), sel,
      h("button", { class: "btn", type: "button", onclick: newCaseDialog }, "새 사건"),
      h("button", { class: "btn", type: "button", onclick: importDialog }, "사건 가져오기"),
      h("label", { for: "examiner", class: "muted small" }, "조사자"), exam, h("span", { class: "muted small ws", title: S.workspace }, "작업 루트 ", mono(S.workspace)),
      h("button", { class: "btn", type: "button", disabled: !S.caseId, title: S.caseId ? `사건 폴더: ${S.workspace}\\${S.caseId}` : "사건을 먼저 고르세요",
        onclick: () => guard(async () => { const r = await api(`/api/case/${S.caseId}/open_folder`, {}); toast(`탐색기로 열었습니다: ${r.path}`); }) }, "사건 폴더 열기"),
      h("span", { style: "flex:1" }), themeControl(), h("button", { class: "btn", type: "button", disabled: !S.caseId, onclick: auditDialog }, "감사 로그")),
    h("nav", { class: "stepper", "aria-label": "조사 단계" }, names.map((n, i) => h("button", {
      class: "step" + (st["s" + (i + 1)] ? " done" : ""), type: "button", "aria-current": S.stage === i + 1 ? "step" : null,
      onclick: () => goStage(i + 1),
    }, h("span", { class: "n" }, st["s" + (i + 1)] ? "✓" : String(i + 1)), n))),
    h("div", { class: "jobbar", id: "jobbar", hidden: true }));
  renderJob();
}
// 토글 칩: 켜짐·꺼짐을 작은 스위치 모양 표지로 보인다(체크박스 대신)
function toggleChip(label, on, onChange, opts = {}) {
  const b = h("button", { type: "button", class: "tchip" + (opts.cls ? " " + opts.cls : ""), "aria-pressed": on ? "true" : "false",
    disabled: !!opts.disabled, title: opts.title || "",
    onclick: () => { const v = b.getAttribute("aria-pressed") !== "true"; b.setAttribute("aria-pressed", v ? "true" : "false"); onChange(v, b); } },
    label);
  return b;
}
// 제품 고르기 칩(로고와 제품 색)
function productChips(onChange) {
  return h("span", { class: "tchips", role: "group", "aria-label": "에이전트" }, ["claude", "codex"].map((p) => toggleChip(pname(p), S.products.includes(p), (v) => {
    S.products = v ? [...new Set([...S.products, p])] : S.products.filter((x) => x !== p);
    if (onChange) onChange();
  }, { cls: "prod " + p })));
}
// 펼침 영역: 화살표 대신 제목·개수와 '보기/숨기기' 버튼이 있는 머리 줄을 둔다
function reveal(label, open, ...content) {
  const body = h("div", { class: "rv-body", hidden: !open }, content);
  const state = h("span", { class: "rv-state" }, open ? "숨기기" : "보기");
  const box = h("div", { class: "reveal" + (open ? " open" : "") });
  const btn = h("button", { type: "button", class: "rv-head", "aria-expanded": open ? "true" : "false", onclick: () => {
    const o = body.hidden; body.hidden = !o; box.classList.toggle("open", o);
    btn.setAttribute("aria-expanded", o ? "true" : "false"); state.textContent = o ? "숨기기" : "보기";
  } }, h("span", { class: "rv-label" }, label), state);
  box.append(btn, body);
  return box;
}
function concl(text, sub, basis) {
  return h("div", null, h("h1", { class: "concl" }, text), sub ? h("p", { class: "concl-sub" }, sub) : null,
    basis ? h("div", { class: "basis" }, reveal("판단 근거", false, basis)) : null);
}
function skeleton() {
  return h("div", { "aria-busy": "true", "aria-label": "불러오는 중" }, h("i", { class: "skel h28 w60" }), h("i", { class: "skel w40" }),
    h("div", { class: "verdict-card" }, [1, 2, 3, 4].map(() => h("div", { class: "stat" }, h("i", { class: "skel w40" }), h("i", { class: "skel h28 w60" })))),
    h("i", { class: "skel" }), h("i", { class: "skel" }), h("i", { class: "skel w60" }));
}
function empty(title, text, btn) { return h("div", { class: "empty" }, h("b", null, title), text, btn ? h("div", { style: "margin-top:8px" }, btn) : null); }
function twoCols(fn) {
  return h("div", { class: "cols fill" }, ["W", "A"].map((p) => h("section", { class: "col " + p, "aria-label": devName(p) },
    h("h2", null, devChip(p), p === "W" ? "Windows" : "Android"), fn(p))));
}

// 단계 이동: 이전·다음 버튼과 단계 탭이 함께 쓴다. 이동하면 맨 위로 올라가 결론 문장(h1)에 포커스를 둔다
const STEP_NAMES = ["증거 로드", "서비스 식별·수집", "아티팩트 분석", "원격제어 분석", "보고서"];
const STEP_NO = ["①", "②", "③", "④", "⑤"];
function goStage(n) {
  if (n < 1 || n > STEP_NAMES.length) return;
  if (n >= 3 && S.c && !agentGate(n)) return;
  S.stage = n; S.focusTop = true; render();
}
// 지금 고른 에이전트(②의 에이전트 버튼). 고른 적이 없으면 사건에 저장된 목록
function selAgents() {
  if (!S.products) S.products = S.c && S.c.case.products && S.c.case.products.length ? S.c.case.products.slice() : ["claude", "codex"];
  return S.products;
}
// 에이전트별 준비 상태: 수집(기존 수집본이거나 그 에이전트로 수집한 증거가 있음), 분석, 원격제어 분석, 보고서
function agentStatus(p) {
  const list = evs();
  const collected = list.length > 0 && list.some((e) => e.kind === "collection" || (e.acquired && (!e.products || !e.products.length || e.products.includes(p))));
  const a = (S.c.analysis || {})[p] || {};
  return { p, collected, events: !!a.has_events, rc: !!a.has_rc, report: !!a.has_report };
}
const STAGE_NEED = { 3: ["events", "아티팩트 분석"], 4: ["rc", "원격제어 분석"], 5: ["report", "보고서"] };
// 고른 에이전트 가운데 그 단계에 필요한 결과가 없는 것이 있으면 창을 띄우고 이동하지 않는다
function agentGate(n) {
  const sel = selAgents();
  const [key, stageName] = STAGE_NEED[n];
  const st = sel.map(agentStatus);
  const missing = st.filter((x) => !x[key]);
  if (sel.length && !missing.length) return true;
  const ready = Object.entries(S.c.analysis || {}).filter(([, a]) => a[key === "events" ? "has_events" : key === "rc" ? "has_rc" : "has_report"]).map(([p]) => p);
  const notCollected = missing.filter((x) => !x.collected);
  // 아직 아무 에이전트도 분석하지 않은 새 사건: 분석은 ③·④ 화면에서 실행하므로 막지 않는다(수집은 되어 있어야 한다)
  if (sel.length && !notCollected.length && !ready.length) return true;
  const pill = (ok, yes, no) => h("span", { class: "pill " + (ok ? "done" : "todo") }, ok ? yes : no);
  const body = h("div", null,
    h("p", null, sel.length ? `고른 에이전트 가운데 ${missing.map((x) => PNAME[x.p]).join(", ")}의 ${stageName} 결과가 없습니다. 지금 보이는 결과는 다른 에이전트의 것이라 넘어가지 않았습니다.`
      : "고른 에이전트가 없습니다. ②에서 에이전트를 고르세요."),
    sel.length ? h("div", { class: "tw" }, h("table", { class: "fixed-tbl" },
      h("colgroup", null, ["28%", "24%", "24%", "24%"].map((w) => h("col", { style: `width:${w}` }))),
      h("thead", null, h("tr", null, ["에이전트", "수집", "분석", stageName].map((t) => h("th", null, t)))),
      h("tbody", null, st.map((x) => h("tr", null, h("td", null, pname(x.p, true)), h("td", null, pill(x.collected, "수집됨", "수집 전")),
        h("td", null, pill(x.events, "분석됨", "분석 전")), h("td", null, pill(x[key], "있음", "없음"))))))) : null,
    h("p", { class: "muted small" }, notCollected.length ? "수집하지 않은 에이전트가 있으면 ②에서 그 에이전트로 다시 수집하세요. 수집은 됐고 분석만 없으면 바로 분석을 실행할 수 있습니다."
      : "수집은 되어 있습니다. 고른 에이전트로 분석을 실행하면 이 단계로 넘어갈 수 있습니다."));
  const btns = [];
  if (ready.length) btns.push({ text: `이미 분석한 ${ready.map((p) => PNAME[p]).join("·")}로 보기`, onclick: () => { S.products = ready.slice(); S.stage = n; S.focusTop = true; render(); } });
  if (notCollected.length) btns.push({ text: "② 수집으로 이동", primary: true, onclick: () => { S.stage = 2; S.focusTop = true; render(); } });
  else if (sel.length) btns.push({ text: "고른 에이전트로 분석 실행", primary: true, onclick: () => { runAnalyzeThen(n); } });
  btns.unshift({ text: "닫기" });
  modal(`${STEP_NO[n - 1]} ${stageName}: 고른 에이전트의 결과가 없습니다`, body, btns);
  return false;
}
// 고른 에이전트로 분석을 실행하고, 끝나면 원래 가려던 단계로 간다
function runAnalyzeThen(n) {
  guard(async () => {
    if (S.job && S.job.status === "running") { toast("이미 실행 중인 작업이 있습니다", true); return; }
    const r = await api(`/api/case/${S.caseId}/analyze`, { products: selAgents() });
    S.idx = {}; S.rc = {};
    trackJob(r.job_id, "분석 실행", async () => { await reloadCase(); goStage(n); });
  });
}
function stepNav() {
  const i = S.stage, prev = i - 1, next = i + 1;
  return h("nav", { class: "step-nav", "aria-label": "단계 이동" },
    prev >= 1 ? h("button", { class: "btn", type: "button", onclick: () => goStage(prev) }, `이전 단계: ${STEP_NO[prev - 1]} ${STEP_NAMES[prev - 1]}`) : h("span"),
    next <= STEP_NAMES.length ? h("button", { class: "btn primary", type: "button", onclick: () => goStage(next) }, `다음 단계: ${STEP_NO[next - 1]} ${STEP_NAMES[next - 1]}`) : h("span"));
}

let renderSeq = 0;
function render() {
  document.body.dataset.prod = "";     // 제품 색은 ③·④에서 제품을 고를 때만 입힌다
  renderTop();
  const main = $("#view");
  const v = h("div", null);
  const seq = ++renderSeq;
  if (!S.caseId || !S.c) {
    clear(main).append(v);
    v.append(concl("사건을 선택하거나 새로 만드세요.", "사건 하나에 데스크톱 증거와 휴대폰 증거를 함께 넣을 수 있습니다.", null),
      empty("사건이 없습니다", "위쪽 '새 사건'으로 만들거나, 이미 수집한 자료가 있으면 '사건 가져오기'로 cases 폴더의 사건 파일을 불러오세요.",
        h("button", { class: "btn primary", type: "button", onclick: newCaseDialog }, "새 사건 만들기")));
    return;
  }
  const fns = [null, viewEvidence, viewIdentify, viewArtifacts, viewRc, viewReport];
  // 150ms 안에 끝나지 않으면 최종 배치와 같은 모양의 자리표시를 보인다
  setTimeout(() => { if (seq === renderSeq && !v.isConnected) clear(main).append(skeleton()); }, 150);
  Promise.resolve(fns[S.stage](v)).catch((e) => { v.append(h("div", { class: "warn" }, e.message || String(e))); })
    .then(() => {
      if (seq !== renderSeq) return;
      v.classList.add("stage-view");
      if (![...v.children].some((c) => c.classList.contains("fill"))) {
        const wrap = h("div", { class: "fill fill-wrap" });
        wrap.append(...v.childNodes);
        v.append(wrap);
      }
      v.append(stepNav());
      clear(main).append(v);
      if (v.afterAttach) v.afterAttach();
      if (S.focusTop) {
        S.focusTop = false;
        window.scrollTo(0, 0);
        const t = main.querySelector("h1");
        if (t) { t.tabIndex = -1; t.focus({ preventScroll: true }); }
      }
    });
}

// ------------------------------------------------------------------ 대화상자: 사건
// 입력 칸 위에 이름표를 둔다(자리표시 글자를 이름표 대신 쓰지 않는다)
function labeled(text, input, hint, extra) {
  const id = "f" + Math.random().toString(36).slice(2, 9);
  input.id = id;
  return h("div", { class: "lfield" }, h("label", { for: id }, text), h("div", { class: "field" }, input, extra || null),
    hint ? h("div", { class: "muted small" }, hint) : null);
}
function newCaseDialog() {
  const id = h("input", { type: "text", class: "txt", placeholder: "CASE-001" });
  const title = h("input", { type: "text", class: "txt" });
  const ex = h("input", { type: "text", class: "txt" });
  modal("새 사건", h("div", null, labeled("사건 ID", id, "작업 폴더 이름으로도 쓰입니다."), labeled("제목(선택)", title), labeled("조사자", ex)), [
    { text: "취소" }, {
      text: "만들기", primary: true, onclick: async () => {
        const r = await guard(() => api("/api/cases", { case_id: id.value, title: title.value, examiner: ex.value }));
        if (!r) return false;
        await loadCases(); await selectCase(r.case_id); S.stage = 1; render();
      },
    }]);
}
async function importDialog() {
  const lst = await guard(() => api("/api/v1cases"));
  const path = h("input", { type: "text", class: "txt", placeholder: "사건 파일.json" });
  const id = h("input", { type: "text", class: "txt" });
  modal("사건 가져오기", h("div", null, h("p", { class: "muted" }, "cases 폴더의 사건 파일(.json)을 새 사건으로 가져옵니다. 수집본은 복사하지 않고 경로만 참조합니다."),
    labeled("사건 파일", path, "cases 폴더의 파일 이름이나 전체 경로를 적거나, 아래 목록에서 고르세요.",
      h("button", { class: "btn", type: "button", onclick: () => { const done = (p) => { path.value = p; if (!id.value) id.value = p.split(/[\\/]/).pop().replace(/\.json$/i, ""); };
        nativePick("file", path.value, "사건 파일 고르기", ["사건 파일(*.json)", "*.json", "모든 파일", "*.*"], done, () => browseDialog(true, "", done)); } }, "찾아보기")),
    labeled("새 사건 ID", id, "비워 두면 파일 이름을 씁니다."),
    lst && lst.cases.length ? h("div", { class: "tw", style: "max-height:220px;overflow:auto" }, h("table", null, h("thead", null, h("tr", null, ["파일", "표시 이름", "에이전트"].map((t) => h("th", null, t)))),
      h("tbody", null, lst.cases.map((x) => h("tr", { class: "clickable", onclick: () => { path.value = x.file; id.value = x.case_id; } }, h("td", null, mono(x.file)), h("td", null, x.display_name || "-"), h("td", null, x.product)))))) : null), [
    { text: "취소" }, {
      text: "가져오기", primary: true, onclick: async () => {
        const cid = (id.value || path.value.split(/[\\/]/).pop().replace(/\.json$/i, "")).trim();
        const r = await guard(() => api(`/api/case/${encodeURIComponent(cid)}/import_v1`, { path: path.value }));
        if (!r) return false;
        await loadCases(); await selectCase(r.case_id); S.stage = 2; render();
      },
    }]);
}
async function auditDialog() {
  const d = await guard(() => api(`/api/case/${S.caseId}/audit`));
  if (!d) return;
  const rows = d.audit.slice().reverse();
  modal("감사 로그 (" + rows.length + "건, 최신순)", h("div", { class: "tw" }, h("table", null,
    h("thead", null, h("tr", null, ["시각(UTC)", "조사자", "동작", "인자", "결과"].map((t) => h("th", null, t)))),
    h("tbody", null, rows.map((r) => h("tr", null, h("td", null, mono(r.ts_utc || "")), h("td", null, r.examiner || ""), h("td", null, r.action),
      h("td", null, mono(JSON.stringify(r.args || {}).slice(0, 300))), h("td", null, typeof r.result === "string" ? r.result : JSON.stringify(r.result))))))), null, true);
}

// ------------------------------------------------------------------ ① 증거 로드
async function viewEvidence(v) {
  if (!S.adapters) S.adapters = (await api("/api/adapters")).platforms;
  const w = evOf("W").length, a = evOf("A").length;
  const cnt = w + a;
  const mode = w && a ? "두 기기를 맞춰 보는 교차 분석을" : w ? "PC 기록 분석을" : a ? "휴대폰 기록 분석을" : "";
  v.append(cnt ? concl(`증거 ${cnt}건을 추가했습니다(데스크톱 ${w}, 휴대폰 ${a}). ${mode} 할 수 있습니다.`, "한쪽 증거만 있어도 알 수 있는 데까지 분석하고, 둘 다 있으면 교차분석을 더합니다.", h("p", null, "원본은 읽기만 하고 바꾸지 않습니다. 증거를 추가할 때 이미지 해시나 수집본 manifest 해시를 기록합니다."))
    : concl("아직 추가한 증거가 없습니다. 데스크톱이나 휴대폰 증거를 한 건 이상 추가하세요.", "이미 수집한 자료가 있으면 '기존 수집본'으로 바로 넣고, 없으면 이미지, 추출 폴더, 라이브 연결 가운데 하나를 고르세요.", null));
  v.append(twoCols((p) => {
    const f = S.form[p] || (S.form[p] = { key: "", source: "", serial: "" });
    const opts = S.adapters[p] || [];
    const cur = opts.find((o) => o.kind + "/" + o.adapter === f.key);
    const body = h("div", null);
    body.append(h("div", { class: "seg", role: "group", "aria-label": "증거 형태" }, opts.map((o) => h("button", {
      class: "btn", type: "button", "aria-pressed": o.kind + "/" + o.adapter === f.key ? "true" : "false",
      onclick: () => { f.key = o.kind + "/" + o.adapter; f.source = ""; if (o.kind === "live" && p === "A") loadDevices(); render(); },
    }, o.label))));
    if (!cur) body.append(h("p", { class: "muted" }, "위에서 증거 형태를 고르세요."));
    else {
      body.append(h("p", { class: "muted small" }, cur.description));
      if (cur.kind === "live" && p === "A") {
        body.append(h("div", { class: "muted small" }, S.devices ? (S.devices.message || "") : "기기 목록을 불러오는 중…"),
          h("div", { class: "dev-pick", role: "radiogroup", "aria-label": "연결된 기기" }, (S.devices ? S.devices.devices : []).map((d) => h("button", {
            type: "button", role: "radio", class: "dev-opt", "aria-checked": f.serial === d.serial ? "true" : "false",
            onclick: (ev) => { f.serial = d.serial; for (const b of ev.currentTarget.parentNode.children) b.setAttribute("aria-checked", b === ev.currentTarget ? "true" : "false"); },
          }, h("i", { class: "ficon dev-phone", "aria-hidden": "true" }), h("span", null, h("strong", null, d.model || "Android 기기"), h("span", { class: "mono small" }, d.serial)),
            h("span", { class: "chip " + (d.state === "device" ? "ok" : "no") }, d.state)))),
          h("button", { class: "btn", type: "button", onclick: loadDevices }, "기기 목록 새로고침"));
      } else if (cur.kind === "live") {
        body.append(h("p", null, "대상: 이 도구를 실행 중인 PC"));
      } else {
        const inp = h("input", { type: "text", class: "txt", value: f.source, placeholder: cur.inputs, "aria-label": cur.inputs, oninput: (e) => { f.source = e.target.value; } });
        const set = (x) => { f.source = x; inp.value = x; };
        const both = cur.kind === "collection" && p === "A";
        const fileFilters = cur.kind === "image" ? (p === "W" ? ["VHD·VHDX 이미지", "*.vhd;*.vhdx", "모든 파일", "*.*"] : ["압축 파일(tar·zip)", "*.tar;*.tar.gz;*.tgz;*.zip", "모든 파일", "*.*"])
          : ["앱 폴더 tar", "*.tar", "모든 파일", "*.*"];
        const pickFolder = () => nativePick("folder", f.source, `${cur.label} 고르기`, [], set, () => browseDialog(false, f.source, set, false));
        const pickFile = () => nativePick("file", f.source, `${cur.label} 고르기`, fileFilters, set, () => browseDialog(true, f.source, set, false));
        body.append(h("div", { class: "field" }, inp,
          cur.kind === "image" ? h("button", { class: "btn", type: "button", onclick: pickFile }, "파일 찾아보기")
            : both ? [h("button", { class: "btn", type: "button", onclick: pickFolder }, "폴더 찾아보기"), h("button", { class: "btn", type: "button", onclick: pickFile }, "tar 파일 찾아보기")]
              : h("button", { class: "btn", type: "button", onclick: pickFolder }, "폴더 찾아보기")));
      }
      body.append(h("button", {
        class: "btn primary", type: "button", onclick: () => guard(async () => {
          const source = cur.kind === "live" ? (p === "A" ? f.serial : "local") : f.source;
          if (!source) { toast("경로나 기기를 입력하세요", true); return; }
          const r = await api(`/api/case/${S.caseId}/evidence`, { platform: p, kind: cur.kind, adapter: cur.adapter, source, options: {} });
          toast(`증거 '${evName(r.evidence_id)}'를 추가했습니다`);
          f.source = "";
          await reloadCase();
          if (r.hash_job) trackJob(r.hash_job, "원본 SHA-256 계산");
        }),
      }, "추가"));
    }
    const cards = evOf(p).map(evCard);
    return h("div", null, body, h("h3", null, "추가한 증거"), cards.length ? cards : empty("이 기기의 증거가 없습니다", p === "W" ? "데스크톱 증거를 넣으면 PC 기록을 분석할 수 있습니다." : "휴대폰 증거를 넣으면 휴대폰 단독 분석과 교차분석을 할 수 있습니다."));
  }));
}
async function loadDevices() {
  S.devices = await guard(() => api("/api/android/devices")) || { devices: [], message: "기기 목록을 읽지 못했습니다." };
  if (S.stage === 1) render();
}
const KIND_TXT = { image: "이미지 파일", folder: "추출 폴더", live: "라이브 연결", collection: "기존 수집본" };
// 증거 카드: 머리(형태 아이콘·ID·기기·형태), 진행 단계(추가 → 식별 → 수집), 원본 경로, 세부 값, 동작 순서로 둔다
function evName(id) {
  const m = /^([WA])(\d+)$/.exec(String(id || ""));
  return m ? `${m[1] === "W" ? "데스크톱" : "휴대폰"} ${m[2]}` : String(id || "");
}
const KIND_ICON = { image: "ek-image", folder: "ek-folder", live: "ek-live", collection: "ek-coll" };
function evCard(e) {
  const sha = e.source_sha256 || (e.manifest_sha256 ? Object.values(e.manifest_sha256)[0] : "");
  const profs = e.profiles || [];
  const ident = !!(S.c && S.c.identify && S.c.identify[e.id]);
  const isColl = e.kind === "collection";
  const pill = (label, state) => h("span", { class: "pill " + state }, label);
  return h("article", { class: "ev-card dev-" + e.platform },
    h("header", { class: "ev-head" },
      h("i", { class: "ek " + (KIND_ICON[e.kind] || "ek-folder"), "aria-hidden": "true" }),
      h("strong", { class: "ev-id", title: `증거 ID ${e.id}(수집본 폴더 evidence\\${e.id})` }, evName(e.id)), h("span", { class: "muted small" }, KIND_TXT[e.kind] || e.kind),
      pill(ident ? "식별 완료" : "식별 전", ident ? "done" : "todo"),
      pill(e.acquired ? (isColl ? "수집 건너뜀" : "수집 완료") : (isColl ? "수집 필요 없음" : "수집 전"), e.acquired ? "done" : isColl ? "skip" : "todo"),
      h("span", { style: "flex:1" }),
      h("button", { class: "btn small" + (ident && (e.acquired || isColl) ? "" : " primary"), type: "button", onclick: () => goStage(2) },
        !ident ? "식별하기" : !(e.acquired || isColl) ? "수집하기" : "②에서 보기"),
      h("button", { class: "btn small ghost-danger", type: "button", title: "목록에서 빼기(파일은 지우지 않음)", onclick: async () => {
        if (await confirmBox("증거 제거", `'${evName(e.id)}'를 목록에서 뺍니다. 원본과 수집본 파일은 지우지 않고, 제거했다는 표시만 남깁니다.`, "제거")) { await guard(() => api(`/api/case/${S.caseId}/evidence/${e.id}/remove`, {})); await reloadCase(); }
      } }, "제거")),
    h("div", { class: "icard-src mono", title: e.source }, e.kind === "live" ? (e.platform === "A" ? `adb 기기 ${e.source}` : "이 도구를 실행 중인 PC") : e.source),
    h("div", { class: "ev-line muted small" },
      h("span", null, "추가 " + (e.intake_utc ? fmtTs(e.intake_utc).slice(0, 16) : "-")),
      h("span", { title: sha || "" }, "해시 " + (sha ? sha.slice(0, 12) + "…" : (e.kind === "image" ? "계산 중" : "수집할 때 기록"))),
      profs.length > 1 ? h("span", null, "프로필 ", h("select", { class: "sel inline", "aria-label": "프로필", onchange: (ev) => guard(() => api(`/api/case/${S.caseId}/evidence/${e.id}/profile`, { profile: ev.target.value })) },
        profs.map((x) => h("option", { value: x, selected: x === e.profile }, x)))) : (profs[0] || e.profile ? h("span", null, "프로필 " + (profs[0] || e.profile)) : null)));
}

// ------------------------------------------------------------------ ② 서비스 식별·수집
function installTxt(v) { return v === true ? "설치됨" : v === false ? "없음" : "알 수 없음"; }
// 식별 결과 해석(백엔드 형식은 그대로 두고 화면에서만 풀이한다)
function svcView(s) {
  const comp = s.components || {};
  const hasId = comp.versionCode != null || comp.uid != null;
  const installed = s.installed === true || hasId ? true : s.installed;
  const raw = s.version == null ? "" : String(s.version).trim();
  const unknownVer = !raw || /^(unknown|none|null|n\/a)$/i.test(raw);
  const ver = unknownVer ? (comp.versionCode != null ? `버전 미상(versionCode ${comp.versionCode})` : "버전 미상") : raw;
  const comps = Object.entries(comp).map(([k, x]) => `${k} ${/^(unknown|none|null)$/i.test(String(x)) ? "미상" : x}`).join(", ");
  return { installed, ver, comps: comps || "-", unknownVer };
}
function viewIdentify(v) {
  const all = evs();
  const ident = S.c.identify;
  const done = all.filter((e) => ident[e.id]);
  // 같은 제품·기기는 사용자 프로필이 여럿이어도 한 번만 적고 원격 지표 수는 더한다
  const agg = new Map();
  for (const e of done) for (const s of ident[e.id].services || []) {
    if (s.installed !== true && s.data_present !== true) continue;
    const k = `${PNAME[s.product] || s.product}(${devName(e.platform)})`;
    agg.set(k, (agg.get(k) || 0) + (s.rc_indicators || []).length);
  }
  const found = [...agg].map(([k, n]) => `${k} 원격 지표 ${n}건`);
  v.append(!all.length ? concl("먼저 ①에서 증거를 추가하세요.", null, null)
    : !done.length ? concl("증거마다 '식별 실행'을 눌러 설치된 서비스와 버전을 확인하세요.", "식별은 원본을 읽기만 합니다.", null)
      : concl(found.length ? "식별된 서비스: " + found.join(", ") : "확인된 대상 서비스가 없습니다. 증거나 프로필을 다시 확인하세요.", `식별 ${done.length}/${all.length}건, 수집 ${all.filter((e) => e.acquired || e.kind === "collection").length}/${all.length}건 완료(기존 수집본은 따로 수집하지 않아도 완료로 봅니다)`,
        h("p", null, "설치 여부는 버전 정보, 설치 폴더, 데이터 폴더 등으로 판단합니다. '알 수 없음'은 그 증거 형태로는 확인할 수 없다는 뜻입니다.")));
  if (!all.length) { v.append(empty("증거가 없습니다", "① 증거 로드에서 증거를 추가하세요.", h("button", { class: "btn", type: "button", onclick: () => goStage(1) }, "①로 이동"))); return; }
  S.products = S.products || (S.c.case.products && S.c.case.products.length ? S.c.case.products.slice() : ["claude", "codex"]);
  v.append(h("div", { class: "panel ctl-row" }, h("strong", null, "에이전트"), productChips()));
  const todoIdent = all.filter((e) => !S.c.identify[e.id]).map((e) => evName(e.id));
  const todoAcq = all.filter((e) => S.c.identify[e.id] && !e.acquired).map((e) => evName(e.id));
  if (todoIdent.length || todoAcq.length) {
    v.append(h("div", { class: "note" }, h("strong", null, "남은 할 일 "),
      todoIdent.length ? `식별: ${todoIdent.join(", ")}. ` : "",
      todoAcq.length ? `수집(또는 수집 건너뛰기): ${todoAcq.join(", ")}. 증거 카드의 '수집하기' 또는 '수집 건너뛰기' 버튼을 누르세요.` : ""));
  }
  v.append(twoCols((p) => {
    const list = evOf(p);
    return list.length ? list.map(identCard) : empty("이 기기의 증거가 없습니다", "①에서 증거를 추가하세요.");
  }));
}
// 수집 계획: 누르는 즉시 팝업을 열고 계산 중임을 보인다(라이브 PC는 파일 수·크기 계산에 수십 초 걸릴 수 있다).
// 계산한 계획은 증거별로 기억해 다시 열 때 바로 보이고, '다시 계산'으로 새로 만든다
async function openPlan(e, btn, force) {
  if (!force && S.plans[e.id]) { planDialog(e, S.plans[e.id]); return; }
  if (openPlan.busy) return;
  openPlan.busy = true;
  const label = btn ? btn.textContent : "";
  if (btn) { btn.disabled = true; btn.textContent = "계산 중…"; }
  const req = (openPlan.seq = (openPlan.seq || 0) + 1);
  modal(`수집 계획: ${evName(e.id)}`, h("div", { "aria-busy": "true" },
    h("p", null, "수집할 항목과 파일 수·크기를 계산하는 중입니다. 라이브 PC는 수십 초 걸릴 수 있습니다."),
    h("div", { class: "progress indet", role: "progressbar", "aria-label": "계산 중" }, h("i")),
    h("i", { class: "skel" }), h("i", { class: "skel" }), h("i", { class: "skel w60" })), [{ text: "닫기" }], true);
  try {
    const broad = !!(S.plans[e.id] && S.plans[e.id].broad);
    const r = await api(`/api/case/${S.caseId}/plan`, { eid: e.id, products: S.products, profile: e.profile, broad });
    S.plans[e.id] = { items: r.items, off: new Set(), broad };
    // 계산 중에 팝업을 닫았으면 다시 열지 않는다
    if (req === openPlan.seq && $("#modal-root .modal")) planDialog(e, S.plans[e.id]);
    else toast(`수집 계획을 계산했습니다(${evName(e.id)}). '수집하기'를 누르면 바로 열립니다`);
  } catch (err) {
    if ($("#modal-root .modal")) modal(`수집 계획: ${evName(e.id)}`, h("div", { class: "warn" }, "수집 계획을 만들지 못했습니다: " + (err.message || err)), [{ text: "닫기" }]);
    else toast("수집 계획을 만들지 못했습니다: " + (err.message || err), true);
  } finally {
    openPlan.busy = false;
    if (btn && btn.isConnected) { btn.disabled = false; btn.textContent = label; }
  }
}
// 증거 카드: ① 식별 → ② 수집. 지금 해야 할 일을 주 버튼과 안내 문장으로 보인다
function identCard(e) {
  const res = S.c.identify[e.id];
  const busy = !!(S.job && S.job.status === "running");
  const isColl = e.kind === "collection";
  const acquired = !!e.acquired;
  const identify = () => guard(async () => { const r = await api(`/api/case/${S.caseId}/identify`, { eid: e.id }); trackJob(r.job_id, `식별: ${evName(e.id)}`); });
  const skip = () => guard(async () => { await api(`/api/case/${S.caseId}/acquire`, { eid: e.id, products: S.products }); toast("수집을 건너뛰고 완료로 표시했습니다"); await reloadCase(); });
  // 다음 할 일: 주 버튼 하나와 짧은 안내(끝났으면 안내 없음)
  let hint = "", primary = null;
  if (!res) {
    hint = "어떤 서비스가 설치되어 있는지 먼저 식별하세요.";
    primary = h("button", { class: "btn small primary", type: "button", disabled: busy, onclick: identify }, "식별 실행");
  } else if (isColl && !acquired) {
    hint = "기존 수집본이라 수집할 필요가 없습니다. 건너뛰면 분석 대상이 됩니다.";
    primary = h("button", { class: "btn small primary", type: "button", disabled: busy, onclick: skip }, "수집 건너뛰기");
  } else if (!acquired) {
    hint = "수집할 항목을 팝업에서 확인하고 실행하세요.";
    primary = h("button", { class: "btn small primary", type: "button", disabled: busy, onclick: (ev) => openPlan(e, ev.currentTarget) }, "수집하기");
  } else if (!isColl) {
    primary = h("button", { class: "btn small", type: "button", disabled: busy, onclick: (ev) => openPlan(e, ev.currentTarget) }, "다시 수집");
  }
  const pill = (label, state) => h("span", { class: "pill " + state }, label);
  const card = h("article", { class: "icard dev-" + e.platform },
    h("header", { class: "icard-head" },
      h("strong", { class: "ev-id", title: `증거 ID ${e.id}(수집본 폴더 evidence\\${e.id})` }, evName(e.id)), h("span", { class: "muted small" }, KIND_TXT[e.kind] || e.kind),
      pill(res ? "식별 완료" : "식별 전", res ? "done" : "todo"),
      pill(acquired ? (isColl ? "수집 건너뜀" : "수집 완료") : (isColl ? "수집 필요 없음" : "수집 전"), acquired ? "done" : isColl ? "skip" : "todo"),
      h("span", { style: "flex:1" }),
      primary,
      res ? h("button", { class: "btn small ghost", type: "button", disabled: busy, onclick: identify, title: "증거를 다시 읽어 서비스와 버전을 새로 식별합니다" }, "다시 식별") : null),
    h("div", { class: "icard-src mono", title: e.source }, e.kind === "live" ? (e.platform === "A" ? `adb 기기 ${e.source}` : "이 도구를 실행 중인 PC") : e.source),
    hint ? h("p", { class: "icard-hint" }, hint) : null);
  if (res) {
    card.append(servicesTable(res));
    for (const n of res.notes || []) card.append(h("p", { class: "muted small" }, n));
  }
  const r = S.results[e.id];
  if (r) card.append(acquireResult(r));
  return card;
}
function serviceDialog(s) {
  const inds = s.rc_indicators || [];
  const sv = svcView(s);
  const body = h("div", null,
    h("dl", { class: "kv" }, h("dt", null, "사용자 프로필"), h("dd", null, s.profile || "-"), h("dt", null, "설치 여부"), h("dd", null, installTxt(sv.installed)),
      h("dt", null, "버전"), h("dd", null, sv.ver),
      h("dt", null, "설치 경로"), h("dd", null, (s.install_channel || {}).label ? [s.install_channel.label, h("div", { class: "muted small" }, `근거: ${s.install_channel.basis}, 패키지 ${s.install_channel.package}`)] : "-"),
      h("dt", null, "구성 요소 버전"), h("dd", null, sv.comps || "-"), h("dt", null, "데이터 폴더"), h("dd", null, installTxt(s.data_present))),
    (s.notes || []).map((n) => h("div", { class: "note small" }, n)),
    h("h3", null, `원격 지표 ${inds.length}건`),
    inds.length ? h("div", { class: "tw" }, h("table", { class: "fixed-tbl ind-tbl" },
      h("colgroup", null, h("col", { style: "width:24%" }), h("col", { style: "width:46%" }), h("col", { style: "width:30%" })),
      h("thead", null, h("tr", null, ["지표", "의미", "위치"].map((t) => h("th", null, t)))),
      h("tbody", null, inds.map((i) => h("tr", null, h("td", { class: "ind-id mono" }, i.id), h("td", { class: "small" }, i.meaning || ""),
        h("td", { class: "ind-loc" }, h("div", { class: "mono small", title: i.path || "" }, i.path || ""), i.loc ? h("div", { class: "muted small mono" }, i.loc) : null))))))
      : h("p", { class: "muted" }, "확인된 원격 지표가 없습니다."),
    h("h3", null, "식별 근거"),
    h("div", { class: "tw" }, h("table", { class: "fixed-tbl" },
      h("colgroup", null, h("col", { style: "width:26%" }), h("col", { style: "width:56%" }), h("col", { style: "width:18%" })),
      h("thead", null, h("tr", null, ["근거", "경로", "버전"].map((t) => h("th", null, t)))),
      h("tbody", null, (s.evidence || []).map((x) => h("tr", null, h("td", { class: "small" }, x.what), h("td", { class: "mono small" }, x.path || "-"), h("td", { class: "mono small" }, x.version || "-")))))));
  const nm = s.app && s.app !== (PNAME[s.product] || s.product) ? s.app : (PNAME[s.product] || s.product);
  modal(`${nm}${s.profile ? " · 프로필 " + s.profile : ""}`, body, [{ text: "닫기" }], true);
}
// 서비스 목록: 서비스마다 한 줄(제품·앱·버전·설치·데이터·원격 지표). 누르면 근거와 구성 요소 버전이 팝업으로 열린다
function servicesTable(res) {
  const list = h("div", { class: "svc-list" });
  for (const s of res.services || []) {
    const inds = s.rc_indicators || [];
    const sv = svcView(s);
    const ch = (s.install_channel || {}).label;
    list.append(h("button", { type: "button", class: "svc-row" + (sv.installed === true || s.data_present ? "" : " absent"), title: "누르면 근거와 구성 요소 버전이 팝업으로 열립니다", onclick: () => serviceDialog(s) },
      h("span", { class: "svc-name" }, pname(s.product, true), h("span", { class: "muted small" }, (s.product === "codex" && s.app === "ChatGPT" ? "ChatGPT 데스크톱 앱(Codex 번들)" : (s.app || "")) + (s.profile ? ` · ${s.profile}` : ""))),
      h("span", { class: "svc-ver" }, sv.unknownVer ? h("span", { class: "muted small" }, sv.ver) : h("span", { class: "mono" }, sv.ver), ch ? h("span", { class: "muted small" }, ch) : null),
      h("span", { class: "svc-flags" },
        h("span", { class: "pill " + (sv.installed === true ? "done" : sv.installed === false ? "no" : "skip") }, sv.installed === true ? "설치" : sv.installed === false ? "설치 없음" : "설치 미상"),
        h("span", { class: "pill " + (s.data_present === true ? "done" : "no") }, s.data_present === true ? "데이터" : "데이터 없음")),
      h("span", { class: "svc-rc" + (inds.length ? " on" : "") }, inds.length ? `원격 지표 ${inds.length}` : "원격 지표 0")));
  }
  if (!(res.services || []).length) list.append(h("p", { class: "muted small" }, "서비스 정보가 없습니다."));
  return list;
}
const METHOD = { copy: "복사", hash_only: "해시만", list_hash: "목록+해시", mask: "마스킹 복사", command: "명령 실행", tar: "tar 묶음" };
const VOL = (n) => n <= 2 ? "높음" : n <= 5 ? "중간" : "낮음";
function planTable(pl) {
  return h("div", { class: "tw" }, h("table", { class: "fixed-tbl" },
    h("colgroup", null, ["9%", "22%", "35%", "11%", "7%", "7%", "9%"].map((w) => h("col", { style: `width:${w}` }))),
    h("thead", null, h("tr", null, ["선택", "이름", "원본 경로", "방식", "휘발성", "존재", "크기"].map((t) => h("th", null, t)))),
    h("tbody", null, pl.items.map((it) => h("tr", null,
      h("td", null, toggleChip(!it.exists ? "없음" : pl.off.has(it.id) ? "제외" : "수집", !pl.off.has(it.id) && it.exists, (v, b) => {
        if (v) pl.off.delete(it.id); else pl.off.add(it.id); b.lastChild.textContent = v ? "수집" : "제외"; }, { disabled: !it.exists, cls: "sm" })),
      h("td", null, it.name), h("td", { class: "mono small", title: it.src || "" }, it.src || ""), h("td", null, METHOD[it.method] || it.method), h("td", null, VOL(it.volatility)),
      h("td", null, it.exists ? h("span", { class: "chip ok" }, "있음") : h("span", { class: "chip no", title: it.skip_reason || "" }, "없음")),
      h("td", { class: "num" }, it.files ? `${it.files}개 · ${fmtBytes(it.bytes)}` : it.bytes ? fmtBytes(it.bytes) : "-"))))));
}
function planDialog(e, pl) {
  const ex = pl.items.filter((i) => i.exists);
  const files = ex.reduce((a, i) => a + (i.files || 0), 0), bytes = ex.reduce((a, i) => a + (i.bytes || 0), 0);
  modal(`수집 계획: ${evName(e.id)}`, h("div", null,
    h("p", { class: "muted" }, `수집할 수 있는 항목 ${ex.length}개, 파일 ${files}개(${fmtBytes(bytes)})입니다. 빼고 싶은 항목은 '제외'로 바꾼 뒤 '수집 실행'을 누르세요. 원본은 읽기만 합니다.`),
    h("div", { class: "ctl-row", style: "margin:0 0 10px" },
      toggleChip("폴더 전체 수집(예전 방식)", !!pl.broad, (v) => { S.plans[e.id] = { items: [], off: new Set(), broad: v }; openPlan(e, null, true); },
        { title: "끄면 분석에 쓰는 아티팩트만 모읍니다(기본). 켜면 .claude, Claude-Data, .codex 같은 폴더를 통째로 복사합니다." }),
      h("span", { class: "muted small" }, "수집본 안에는 원본 경로를 그대로 둡니다(예: C\\Users\\<사용자>\\.claude\\projects\\…).")),
    planTable(pl)), [
    { text: "다시 계산", onclick: () => { openPlan(e, null, true); return false; } },
    { text: "취소" },
    { text: "수집 실행", primary: true, onclick: () => { if (S.job && S.job.status === "running") { toast("이미 실행 중인 작업이 있습니다", true); return false; } runAcquire(e, pl); } },
  ], true);
}
async function runAcquire(e, pl) {
  const items = pl.items.filter((i) => i.exists && !pl.off.has(i.id)).map((i) => i.id);
  if (!items.length) { toast("수집할 항목이 없습니다", true); return; }
  let confirmed = false;
  if (e.kind === "live" && e.platform === "A") {
    if (!(await confirmBox("라이브 휴대폰 수집 확인", "수집하는 동안 휴대폰 상태(앱 실행 기록, 로그 등)가 바뀔 수 있습니다. 계속하시겠습니까?", "확인하고 실행"))) return;
    confirmed = true;
  }
  await guard(async () => {
    const r = await api(`/api/case/${S.caseId}/acquire`, { eid: e.id, products: S.products, profile: e.profile, items, confirmed, broad: !!pl.broad });
    trackJob(r.job_id, `수집: ${evName(e.id)}`, async (d) => { S.results[e.id] = d.result; });
  });
}
function acquireResult(r) {
  const s = r.summary || {};
  return h("div", { class: "panel" }, h("strong", null, "수집 결과"),
    h("p", null, `파일 ${s.files ?? "-"}개, ${fmtBytes(s.bytes)}, 잠김 ${s.locked}, 오류 ${s.errors}${s.cancelled ? ", 취소됨" : ""}${s.evtx_converted ? ", 이벤트 로그 변환됨" : ""}`),
    h("p", null, "해시 검증: ", (r.verify || []).map((x) => h("span", { class: "chip " + (x.ok ? "ok" : "conflict"), style: "margin-right:6px" }, `${x.folder} ${x.ok ? "일치" : "불일치"} (확인 ${x.checked})`))),
    (r.locked || []).length ? reveal(`잠김·누락 ${r.locked.length}건`, false, r.locked.map((x) => h("div", null, mono(x)))) : null,
    (r.errors || []).length ? reveal(`오류 ${r.errors.length}건`, false, r.errors.map((x) => h("div", null, x.id + ": " + x.error))) : null);
}

// ------------------------------------------------------------------ 분석 실행 줄(③·④ 공용)
function analysisBar() {
  const all = ["claude", "codex"];
  S.products = S.products || (S.c.case.products && S.c.case.products.length ? S.c.case.products.slice() : all.slice());
  let reparse = false;
  // 라이브·이미지·폴더 증거는 수집을 마쳐야 분석할 수 있다(기존 수집본은 바로 분석)
  const evs = (S.c.case.evidence || []).filter((e) => !e.removed);
  const ready = evs.filter((e) => e.kind === "collection" || e.acquired);
  const pending = evs.filter((e) => !(e.kind === "collection" || e.acquired));
  const KL = { live: "라이브 연결", image: "이미지 파일", folder: "추출 폴더" };
  const warn = pending.length ? h("div", { class: "warn" },
    h("strong", null, ready.length ? "일부 증거를 아직 수집하지 않았습니다. " : "분석할 원본이 아직 없습니다. "),
    `수집하지 않은 증거: ${pending.map((e) => `${evName(e.id)}(${KL[e.kind] || e.kind})`).join(", ")}. `,
    "라이브·이미지·폴더 증거는 ② 서비스 식별·수집 단계에서 '수집 실행'을 해야 분석에 포함됩니다. ",
    ready.length ? "지금 분석하면 수집한 증거만 사용합니다. " : "",
    h("button", { class: "btn", type: "button", onclick: () => goStage(2) }, "② 수집으로 이동")) : null;
  const blocked = !ready.length;
  return h("div", { class: "panel" }, warn, h("div", { class: "ctl-row" }, h("strong", null, "분석 실행"), productChips(),
    h("span", { class: "ctl-sep", "aria-hidden": "true" }),
    toggleChip("다시 파싱", false, (v) => { reparse = v; }, { title: "이전 사건 파일을 지우고 원본부터 다시 읽습니다" }),
    h("button", {
      class: "btn primary", type: "button", title: blocked ? "수집을 마친 증거가 없습니다" : "",
      disabled: blocked || !!(S.job && S.job.status === "running"), onclick: () => guard(async () => {
        const r = await api(`/api/case/${S.caseId}/analyze`, { products: S.products, reparse });
        S.idx = {}; S.rc = {};
        trackJob(r.job_id, "분석 실행");
      }),
    }, "분석 실행"), h("span", { class: "muted small" }, "에이전트별로 분석을 실행합니다.")));
}
function productPicker(stageNo, list) {
  if (!list.includes(S.prodSel[stageNo])) S.prodSel[stageNo] = list[0] || "";
  const cur = S.prodSel[stageNo];
  document.body.dataset.prod = cur || "";
  if (list.length === 1) return h("div", { class: "prod-tabs one" }, h("span", { class: "prod-tab " + cur, "aria-current": "true" }, plogo(cur, "lg"), h("span", null, h("span", { class: "k" }, "분석 에이전트"), h("strong", null, PNAME[cur] || cur))));
  return h("div", { class: "prod-tabs", role: "group", "aria-label": "에이전트" }, list.map((p) => h("button", {
    class: "prod-tab " + p, type: "button", "aria-pressed": cur === p ? "true" : "false", onclick: () => { S.prodSel[stageNo] = p; S.sel = stageNo === 3 ? null : S.sel; render(); },
  }, plogo(p, "lg"), h("span", null, h("span", { class: "k" }, "분석 에이전트"), h("strong", null, PNAME[p] || p)))));
}

// ------------------------------------------------------------------ ③ 아티팩트 분석
async function getIndex(prod, refresh) {
  if (!S.idx[prod] || refresh) S.idx[prod] = await api(`/api/case/${S.caseId}/artifacts/${prod}${refresh ? "?refresh=1" : ""}`);
  return S.idx[prod];
}
async function viewArtifacts(v) {
  const list = prodsAnalyzed("has_events").filter((p) => selAgents().includes(p));
  if (!list.length) {
    v.append(concl("아직 분석 결과가 없습니다. 분석을 실행하면 수집본의 모든 파일을 색인합니다.", null, null), analysisBar(),
      empty("분석 결과 없음", "②에서 증거를 식별·수집한 뒤 위의 '분석 실행'을 누르세요."));
    return;
  }
  v.append(productPicker(3, list));
  const prod = S.prodSel[3];
  // 파일 색인은 수집본이 크면 오래 걸린다. 기다리는 동안에도 화면과 단계 이동 버튼을 먼저 보인다
  if (!S.idx[prod]) {
    if (!S.idxLoading) S.idxLoading = {};
    if (!S.idxLoading[prod]) {
      S.idxLoading[prod] = getIndex(prod).catch((e) => { toast(e.message || String(e), true); })
        .finally(() => { delete S.idxLoading[prod]; if (S.stage === 3 && S.prodSel[3] === prod) render(); });
    }
    v.insertBefore(concl(`${PNAME[prod]} 수집본의 파일 색인을 만드는 중입니다.`, "파일이 많으면 몇 분 걸릴 수 있습니다. 색인이 끝나면 이 화면이 자동으로 바뀝니다. 기다리는 동안 ④ 원격제어 분석으로 먼저 넘어가도 됩니다.", null), v.firstChild);
    v.append(h("div", { class: "panel", "aria-busy": "true" }, h("div", { class: "progress indet", role: "progressbar" }, h("i")),
      h("button", { class: "btn primary", type: "button", style: "margin-top:10px", onclick: () => goStage(4) }, "④ 원격제어 분석으로 이동")));
    return;
  }
  const idx = await getIndex(prod);
  const ents = idx.entries;
  const evFiles = ents.filter((e) => e.event_count > 0);
  const nEv = evFiles.reduce((a, e) => a + e.event_count, 0);
  const nArt = new Set(evFiles.map((e) => e.category || "기타")).size;
  v.insertBefore(concl(evFiles.length ? `${PNAME[prod]} 아티팩트 ${nArt}종, 파일 ${evFiles.length}개에서 사건 ${nEv}건을 해석했습니다.` : `${PNAME[prod]} 아티팩트에서 해석된 사건이 없습니다.`,
    `${PNAME[prod]} 파일 ${ents.length}개를 색인했습니다` + (idx.other_product_files ? `(다른 에이전트 파일 ${idx.other_product_files}개는 이 화면에서 뺐습니다)` : "") + `. 왼쪽 목록에서 파일을 고르면 원본과 해석 결과를 나란히 볼 수 있습니다.`,
    h("p", null, "이 화면은 원본과 해석 결과를 보는 곳입니다. 원격 제어 여부와 원격 지표의 위치는 ④ 원격제어 분석에서 봅니다. 배지 숫자는 그 파일에서 해석된 사건 수입니다. 캐시 파일은 사건이 없으면 숨깁니다.")), v.firstChild);
  const treeBox = h("div", { class: "tree", role: "tree" });
  const q = h("input", { type: "text", class: "txt", placeholder: "파일 경로 검색", value: S.treeQ, "aria-label": "파일 검색", oninput: (e) => { S.treeQ = e.target.value; buildTree(treeBox, ents); } });
  const left = h("div", { class: "art-left" },
    h("div", { class: "seg tree-mode", role: "group", "aria-label": "파일 목록 보기" },
      [["ev", "분석 대상 아티팩트"], ["all", "전체 파일"]].map(([k, t]) => h("button", { class: "btn", type: "button", "aria-pressed": (S.treeMode === "all" ? "all" : "ev") === k ? "true" : "false",
        onclick: () => { S.treeMode = k; render(); } }, t))),
    h("div", { class: "filters" }, q,
      S.treeMode === "all" ? toggleChip("캐시 파일 숨김", S.hideCache, (v) => { S.hideCache = v; buildTree(treeBox, ents); }) : null,
      h("button", { class: "btn", type: "button", onclick: () => guard(async () => { await getIndex(prod, true); render(); }) }, "색인 새로고침")), treeBox);
  buildTree(treeBox, ents);
  const right = h("div", { id: "viewer" });
  const art = h("div", { class: "art fill", style: "margin-top:8px" }, h("div", { class: "panel", style: "margin:0" }, left), right);
  v.append(art);
  // 파일을 고르면 작업 영역(목록 + 원본·해석)이 창에 꼭 맞게 보이도록 그 위치로 스크롤한다
  if (S.fitArt) { S.fitArt = false; if (!window.matchMedia("(min-width: 721px) and (min-height: 560px)").matches) v.afterAttach = () => art.scrollIntoView({ block: "start" }); }
  if (S.sel && S.sel.prod === prod) openFile(right, prod, S.sel);
  else right.append(empty("파일을 고르세요", "왼쪽 목록에서 파일을 누르면 원본과 해석 결과가 열립니다. 배지 숫자는 그 파일에서 해석된 사건 수입니다."));
}
// 분석 대상 아티팩트: 사건이 해석된 파일을 기기 → 분류로 묶어 보인다(원격 여부는 표시하지 않는다)
function evFileList(box, ents) {
  const q = S.treeQ.toLowerCase();
  const use = ents.filter((e) => e.event_count > 0 && (!q || (e.orig || e.rel).toLowerCase().includes(q)))
    .sort((a, b) => (a.device === b.device ? 0 : a.device === "W" ? -1 : 1) || (a.category || "").localeCompare(b.category || "", "ko") || b.event_count - a.event_count);
  if (!use.length) { box.append(h("div", { class: "muted", style: "padding:8px" }, "해석된 사건이 있는 파일이 없습니다. '전체 파일'에서 찾아보세요.")); return; }
  let dev = "", cat = null;
  for (const e of use) {
    if (e.device !== dev) { dev = e.device; cat = null; box.append(h("div", { class: "rcf-head" }, devChip(dev), dev === "W" ? " Windows" : " Android")); }
    if ((e.category || "기타") !== cat) { cat = e.category || "기타"; box.append(h("div", { class: "rcf-cat muted small" }, cat)); }
    const parts = (e.orig || e.rel).split(/[\\/]/), name = parts.pop(), dir = parts.slice(-2).join("\\");
    box.append(h("div", {
      class: "rcf" + (S.sel && S.sel.tag === e.tag && S.sel.rel === e.rel ? " sel" : ""), role: "treeitem", tabindex: 0, title: e.orig || (e.tag + ":" + e.rel),
      onclick: () => { S.sel = { prod: S.prodSel[3], tag: e.tag, rel: e.rel, entry: e, loc: "" }; S.fitArt = true; S.fromRc = null; render(); },
      onkeydown: (ev) => { if (ev.key === "Enter") ev.target.click(); },
    }, h("div", { class: "rcf-l1" }, PNAME[e.product] ? plogo(e.product) : null, h("strong", { class: "mono" }, name)),
      h("div", { class: "rcf-l2 muted small" }, h("span", { class: "mono" }, dir)),
      h("div", { class: "rcf-l3" }, h("span", { class: "chip" }, `사건 ${e.event_count}`), h("span", { class: "muted small" }, fmtBytes(e.size)))));
  }
}
function buildTree(box, ents) {
  clear(box);
  if (S.treeMode !== "all") { evFileList(box, ents); return; }
  const q = S.treeQ.toLowerCase();
  const use = ents.filter((e) => (!S.hideCache || !e.hidden) && (!q || (e.orig || e.rel).toLowerCase().includes(q)));
  if (!use.length) { box.append(h("div", { class: "muted" }, "조건에 맞는 파일이 없습니다.")); return; }
  // 실제 폴더 구조로 트리를 만든다: 기기 → 수집 원본(tag) → 경로 조각. tar 안 파일은 tar 이름 아래에 둔다
  const root = { key: "", name: "", kids: new Map(), files: [], n: 0, rc: 0 };
  const node = (par, name) => {
    let c = par.kids.get(name);
    if (!c) { c = { key: par.key + "\u0001" + name, name, kids: new Map(), files: [], n: 0, rc: 0 }; par.kids.set(name, c); }
    return c;
  };
  for (const e of use) {
    const rc = e.event_count || 0;
    const segs = (e.orig || e.rel).split(/[\\/!]/).filter(Boolean);
    let cur = node(root, "dev:" + e.device);
    cur.n++; cur.rc += rc;
    cur = node(cur, "tag:" + e.tag); cur.n++; cur.rc += rc;
    for (const sg of segs.slice(0, -1)) { cur = node(cur, sg); cur.n++; cur.rc += rc; }
    cur.files.push(e);
  }
  // 하위 폴더가 하나뿐이고 파일이 없는 폴더는 이름을 이어 붙여 한 줄로 줄인다
  const squash = (n) => {
    for (const c of n.kids.values()) squash(c);
    if (!n.name.startsWith("dev:") && !n.name.startsWith("tag:")) {
      while (n.kids.size === 1 && !n.files.length) {
        const [only] = n.kids.values();
        if (only.name.startsWith("tag:")) break;
        n.name = n.name + "\\" + only.name; n.kids = only.kids; n.files = only.files; n.key = only.key;
      }
    }
  };
  for (const c of root.kids.values()) squash(c);
  S.treeOpen = S.treeOpen || new Set();
  const opened = new Set(S.treeOpen);
  // 기기·수집 원본은 처음부터 연다. 검색 중이거나 고른 파일이 있으면 그 경로를 연다
  for (const d of root.kids.values()) { opened.add(d.key); if (d.kids.size === 1) for (const t of d.kids.values()) opened.add(t.key); }
  const openPathTo = (pred) => {
    const walk = (n, trail) => {
      let hit = n.files.some(pred);
      for (const c of n.kids.values()) if (walk(c, [...trail, c.key])) hit = true;
      if (hit) trail.forEach((k) => opened.add(k));
      return hit;
    };
    walk(root, []);
  };
  if (q && use.length <= 3000) openPathTo(() => true);
  if (S.sel) openPathTo((e) => e.tag === S.sel.tag && e.rel === S.sel.rel);
  const badge = (n) => (n ? h("span", { class: "badge ev", title: "해석된 사건 수" }, String(n)) : null);
  const label = (name) => name.startsWith("dev:") ? [devChip(name.slice(4)), name.slice(4) === "W" ? " Windows" : " Android"]
    : name.startsWith("tag:") ? h("span", null, "수집 원본 ", h("span", { class: "mono" }, name.slice(4))) : h("span", { class: "mono" }, name);
  const KIND_ICON = { sqlite: "db", jsonl: "doc", json: "doc", text: "doc", xml: "doc", tar: "box", binary: "bin" };
  const rows = h("div", { class: "ftree", role: "tree" });
  const draw = () => {
    clear(rows);
    const walk = (n, depth) => {
      const kids = [...n.kids.values()].sort((a, b) => (a.name === "dev:W" ? -1 : b.name === "dev:W" ? 1 : 0) || a.name.localeCompare(b.name, "ko", { numeric: true }));
      for (const c of kids) {
        const isOpen = opened.has(c.key);
        rows.append(h("div", {
          class: "tn dir" + (isOpen ? " open" : ""), role: "treeitem", "aria-expanded": isOpen ? "true" : "false", tabindex: 0, style: `--d:${depth}`, title: c.name.replace(/^(dev|tag):/, ""),
          onclick: () => { if (opened.has(c.key)) { opened.delete(c.key); S.treeOpen.delete(c.key); } else { opened.add(c.key); S.treeOpen.add(c.key); } draw(); },
          onkeydown: (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); ev.currentTarget.click(); } },
        }, h("i", { class: "ficon " + (c.name === "dev:W" ? "dev-pc" : c.name === "dev:A" ? "dev-phone" : c.name.startsWith("tag:") ? "src" : isOpen ? "dir-open" : "dir"), "aria-hidden": "true" }), h("span", { class: "tn-name" }, label(c.name)),
          h("span", { class: "tn-n" }, String(c.n)), badge(c.rc)));
        if (isOpen) walk(c, depth + 1);
      }
      const files = n.files.slice().sort((a, b) => a.rel.localeCompare(b.rel, "ko", { numeric: true }));
      for (const e of files.slice(0, 2000)) {
        const nm = (e.orig || e.rel).split(/[\\/!]/).pop();
        rows.append(h("div", {
          class: "tn file" + (S.sel && S.sel.tag === e.tag && S.sel.rel === e.rel ? " sel" : "") + (e.event_count ? " rc" : ""),
          role: "treeitem", tabindex: 0, style: `--d:${depth}`, title: e.tag + ":" + e.rel,
          onclick: () => { S.sel = { prod: S.prodSel[3], tag: e.tag, rel: e.rel, entry: e, loc: "" }; S.fitArt = true; render(); },
          onkeydown: (ev) => { if (ev.key === "Enter") ev.currentTarget.click(); },
        }, h("i", { class: "ficon " + (KIND_ICON[e.kind] || "doc"), "aria-hidden": "true" }), h("span", { class: "tn-name mono" }, nm),
          e.present === false ? h("span", { class: "muted small" }, "없음") : h("span", { class: "tn-n" }, fmtBytes(e.size)), badge(e.event_count)));
      }
      if (files.length > 2000) rows.append(h("div", { class: "tn more muted small", style: `--d:${depth}` }, `나머지 ${files.length - 2000}개는 검색으로 찾으세요.`));
    };
    walk(root, 0);
  };
  draw();
  box.append(h("div", { class: "ftree-bar muted small" }, q ? `검색 결과 파일 ${use.length}개` : `파일 ${use.length}개`,
    h("button", { type: "button", class: "linkbtn", onclick: () => { S.treeOpen.clear(); opened.clear(); for (const d of root.kids.values()) opened.add(d.key); draw(); } }, "모두 접기")), rows);
  if (!box.firstChild) box.append(h("div", { class: "muted" }, "조건에 맞는 파일이 없습니다."));
}

const R = { res: null, hits: [], parsed: null, mode: "auto", offset: 0, table: "", version: "", line: "", limit: 200 };
async function openFile(right, prod, sel) {
  R.pf = null;
  R.mode = "auto"; R.offset = 0; R.table = sel.table || ""; R.version = ""; R.line = (/^L(\d+)/.exec(sel.loc || "") || [])[1] || (sel.line || ""); R.limit = 200; R.rowid = sel.rowid || "";
  const base = `/api/case/${S.caseId}/artifact/${prod}`;
  const qs = (o) => new URLSearchParams(o).toString();
  const ref = { tag: sel.tag, rel: sel.rel };
  const pr = await guard(() => api(`${base}/parsed?${qs(ref)}`));
  R.hits = []; R.parsed = pr;     // 원격 지표 위치는 ④ '원격 지표 위치'에서 본다
  await loadRaw(right, prod, sel);
}
async function loadRaw(right, prod, sel) {
  const base = `/api/case/${S.caseId}/artifact/${prod}`;
  const p = { tag: sel.tag, rel: sel.rel, mode: R.mode, offset: R.offset, limit: R.limit };
  if (R.table) p.table = R.table;
  if (R.version !== "") p.version = R.version;
  if (R.line) p.line = R.line;
  try { R.res = await api(`${base}/raw?${new URLSearchParams(p)}`); R.err = ""; } catch (e) { R.res = null; R.err = e.message; }
  if (R.res && R.line && R.res.offset !== undefined) R.offset = R.res.offset;
  drawViewer(right, prod, sel);
}
function drawViewer(right, prod, sel) {
  clear(right);
  if (S.fromRc) right.append(h("div", { class: "from4" }, h("span", null, `④ 원격제어 분석의 근거에서 이동한 위치입니다${S.fromRc.loc ? ` (${S.fromRc.loc})` : ""}.`),
    h("button", { class: "btn small", type: "button", onclick: () => { S.fromRc = null; S.stage = 4; S.focusTop = true; render(); } }, "④로 돌아가기")));
  const e = sel.entry || {};
  right.append(h("div", { class: "panel", style: "margin:0 0 8px" },
    h("div", null, h("strong", null, "파일 "), mono(e.orig || (sel.tag + ":" + sel.rel))),
    h("div", { class: "muted small" }, `크기 ${fmtBytes(e.size)} · 해시 `, mono((e.sha256 || "").slice(0, 16) + (e.sha256 ? "…" : "없음")), ` · 종류 ${e.kind || "-"}`),
    h("div", { class: "tabs" }, [["split", "나란히"], ["raw", "원본 보기"], ["parsed", "해석 보기"]].map(([k, t]) => h("button", {
      class: "btn", type: "button", "aria-pressed": S.viewMode === k ? "true" : "false", onclick: () => { S.viewMode = k; drawViewer(right, prod, sel); },
    }, t)))));
  if (R.hits.length) {
    right.append(h("ul", { class: "hits" }, h("strong", null, `원격 지표 ${R.hits.length}건`), R.hits.slice(0, 60).map((x) => h("li", null,
      h("button", { class: "btn small", type: "button", onclick: () => jumpHit(right, prod, sel, x) }, x.loc || "이동"), " ", h("strong", null, x.id || ""), " ",
      x.candidate ? h("span", { class: "chip cand" }, "후보") : null, " ", x.meaning || "", x.text ? h("div", { class: "muted small mono" }, String(x.text).slice(0, 160)) : null))));
  }
  const grid = h("div", { class: "viewers " + (S.viewMode === "split" ? "split" : ""), style: S.viewMode === "split" ? "" : "grid-template-columns:1fr" });
  if (S.viewMode !== "parsed") grid.append(rawBox(right, prod, sel));
  if (S.viewMode !== "raw") grid.append(parsedBox(right, prod, sel));
  right.append(grid);
  // 고른 줄은 원본 칸 안에서만 가운데로 옮긴다(페이지 전체는 움직이지 않는다)
  const f = right.querySelector(".ln.focus, tr.focus");
  if (f) requestAnimationFrame(() => { const b = f.closest(".view-body"); if (b) b.scrollTop += f.getBoundingClientRect().top - b.getBoundingClientRect().top - b.clientHeight / 2; });
}
function jumpHit(right, prod, sel, x) {
  const m = /^L(\d+)/.exec(x.loc || "");
  const t = /(?:^|:)([^:]+):rowid=(\d+)/.exec(x.loc || "");
  if (m) { R.line = m[1]; R.offset = 0; }
  else if (t) { R.table = t[1]; R.offset = Math.max(0, Number(t[2]) - 6); R.rowid = t[2]; R.line = ""; }
  loadRaw(right, prod, sel);
}
function hitMaps() {
  const byLine = {}, byRow = {};
  for (const x of R.hits) {
    const l = x.line || ((/^L(\d+)/.exec(x.loc || "") || [])[1]);
    if (l) (byLine[l] = byLine[l] || []).push(x);
    const t = /rowid=(\d+)/.exec(x.loc || "");
    if (t) (byRow[t[1]] = byRow[t[1]] || []).push(x);
  }
  return { byLine, byRow };
}
function pager(right, prod, sel, total) {
  const r = R.res;
  return h("span", null, h("button", { class: "btn", type: "button", disabled: R.offset <= 0, onclick: () => { R.line = ""; R.offset = Math.max(0, R.offset - R.limit); loadRaw(right, prod, sel); } }, "이전"),
    " ", `${R.offset + 1}-${Math.min(total ?? R.offset + R.limit, R.offset + R.limit)}${total != null ? " / " + total : ""} `,
    h("button", { class: "btn", type: "button", disabled: !(r && r.has_more), onclick: () => { R.line = ""; R.offset += R.limit; loadRaw(right, prod, sel); } }, "다음"));
}
function lnRow(no, text, hits, focus) {
  return h("div", { class: "ln" + (hits ? " hit" : "") + (focus ? " focus" : "") }, h("b", null, String(no)),
    h("div", null, hits ? hits.map((x) => h("span", { class: "mean" }, "▶ " + (x.meaning || x.id) + (x.candidate ? " (후보)" : ""))) : null, text));
}
function rawBox(right, prod, sel) {
  const r = R.res;
  const head = h("header", null, h("strong", null, "원본 보기"),
    h("select", { class: "sel", "aria-label": "보기 방식", style: "flex:none;width:auto", onchange: (e) => { R.mode = e.target.value; R.offset = 0; R.table = ""; loadRaw(right, prod, sel); } },
      ["auto", "text", "jsonl", "json", "xml", "sqlite", "hex"].map((m) => h("option", { value: m, selected: m === R.mode }, { auto: "자동", text: "텍스트", jsonl: "JSONL", json: "JSON", xml: "XML", sqlite: "SQLite", hex: "16진" }[m]))));
  const body = h("div", { class: "view-body" });
  if (!r) { body.append(h("div", { class: "warn" }, R.err || "원본을 읽지 못했습니다")); return h("section", { class: "view-box" }, head, body); }
  const { byLine, byRow } = hitMaps();
  const focus = R.line;
  head.append(r.encoding ? h("span", { class: "muted small" }, r.encoding) : null);
  if (r.note) body.append(h("div", { class: "note" }, r.note));
  if (r.mode === "text" || r.mode === "json") {
    head.append(pager(right, prod, sel, r.total_lines));
    body.append(r.lines.map((l) => lnRow(l.no, l.text + (l.truncated ? " …(잘림)" : ""), byLine[l.no], String(l.no) === String(focus))));
    if (r.top_keys) head.append(h("span", { class: "muted small" }, "최상위 키: " + r.top_keys.slice(0, 8).join(", ")));
  } else if (r.mode === "jsonl") {
    head.append(pager(right, prod, sel, r.total_lines));
    body.append(r.records.map((x) => lnRow(x.no, (x.valid ? "" : "[JSON 아님] ") + x.raw + (x.truncated ? " …(잘림)" : ""), byLine[x.no], String(x.no) === String(focus))));
  } else if (r.mode === "xml") {
    head.append(pager(right, prod, sel, r.total_lines));
    body.append(h("div", { class: "tw" }, h("table", null, h("thead", null, h("tr", null, ["키", "형", "값"].map((t) => h("th", null, t)))),
      h("tbody", null, (r.table || []).map((x) => h("tr", null, h("td", null, mono(x.key)), h("td", null, x.type), h("td", null, mono(String(x.value)))))))));
    body.append(reveal("XML 원문", false, r.lines.map((l) => lnRow(l.no, l.text))));
  } else if (r.mode === "sqlite") {
    sqliteBody(right, prod, sel, r, head, body, byRow);
  } else if (r.mode === "tar") {
    head.append(pager(right, prod, sel, r.total_members));
    body.append(h("div", { class: "tw" }, h("table", null, h("thead", null, h("tr", null, ["이름", "형", "크기", "종류"].map((t) => h("th", null, t)))),
      h("tbody", null, r.members.map((m) => h("tr", { class: m.type === "file" ? "clickable" : "", onclick: () => { if (m.type === "file") { const en = (S.idx[prod]?.entries || []).find((x) => x.tag === sel.tag && x.rel === m.path); S.sel = { prod, tag: sel.tag, rel: m.path, entry: en || { size: m.size }, loc: "" }; render(); } } },
        h("td", null, mono(m.name)), h("td", null, m.type), h("td", { class: "num" }, fmtBytes(m.size)), h("td", null, m.kind || "")))))));
  } else {
    head.append(pager(right, prod, sel, r.total_size));
    if (r.wal) body.append(h("div", { class: "note" }, "WAL 요약: " + JSON.stringify(r.wal.summary).slice(0, 300)));
    body.append(r.rows.map((x) => h("div", { class: "ln" }, h("b", null, x.offset), h("div", null, x.hex + "   " + x.ascii))));
  }
  return h("section", { class: "view-box" }, head, body);
}
function sqliteBody(right, prod, sel, r, head, body, byRow) {
  const tbls = r.tables;
  if (tbls) {
    if (r.wal) head.append(walSel(right, prod, sel, r));
    body.append(h("div", { class: "tw" }, h("table", null, h("thead", null, h("tr", null, ["테이블", "행", "열"].map((t) => h("th", null, t)))),
      h("tbody", null, tbls.map((t) => h("tr", { class: "clickable", onclick: () => { R.table = t.name; R.offset = 0; R.line = ""; loadRaw(right, prod, sel); } },
        h("td", null, mono(t.name)), h("td", { class: "num" }, String(t.rows ?? "?")), h("td", null, t.columns.join(", "))))))));
    return;
  }
  head.append(h("button", { class: "btn", type: "button", onclick: () => { R.table = ""; R.offset = 0; loadRaw(right, prod, sel); } }, "테이블 목록"), h("span", { class: "mono" }, r.table));
  if (r.wal) head.append(walSel(right, prod, sel, r));
  head.append(pager(right, prod, sel, r.total_rows));
  if (r.note) body.append(h("div", { class: "note" }, r.note));
  const ri = r.columns.indexOf("rowid");
  const trs = r.rows.map((row) => {
    const hs = ri >= 0 ? byRow[row[ri]] : null;
    const mine = hs ? hs.filter((x) => (x.loc || "").includes(r.table + ":") || !(x.loc || "").includes(":rowid=")) : null;
    return [h("tr", { class: mine && mine.length ? "hitrow" : "", style: String(R.rowid) === String(row[ri]) ? "outline:2px solid var(--focus)" : "" }, row.map((c) => h("td", null, cut(c === null ? "NULL" : String(c), "w-sm")))),
      mine && mine.length ? h("tr", null, h("td", { colspan: row.length }, mine.map((x) => h("span", { class: "mean" }, "▶ " + (x.meaning || x.id) + (x.candidate ? " (후보)" : "")))) ) : null];
  });
  body.append(h("div", { class: "tw" }, h("table", null, h("thead", null, h("tr", null, r.columns.map((c) => h("th", null, c)))), h("tbody", null, trs))));
}
function walSel(right, prod, sel, r) {
  const vs = (r.wal && r.wal.versions) || [];
  return h("select", { class: "sel", "aria-label": "WAL 판", style: "flex:none;width:auto", onchange: (e) => { R.version = e.target.value; R.offset = 0; loadRaw(right, prod, sel); } },
    h("option", { value: "" }, "최신 판(WAL 반영)"), vs.map((x) => h("option", { value: x.version, selected: String(R.version) === String(x.version) }, x.label)));
}
// 해석 보기: 사건 종류 필터와 사건 카드. 카드를 누르면 속성 전체와 의미 설명이 펼쳐진다
const GROUP_CLS = { "수명주기": "g-life", "입력": "g-in", "승인": "g-appr", "실행": "g-exec", "결과": "g-res", "연결·기기": "g-link", "기타": "g-etc" };
const KEY_KO = { cli_session: "세션", thread: "스레드", turn_id: "턴", cse: "원격 세션", env: "환경 ID", local: "Desktop 세션",
  session: "세션", conn: "연결", request_id: "요청", tool_use_id: "도구 호출", message_uuid: "메시지", uuid: "UUID", item_id: "항목" };
const HEAD_ATTRS = ["content_head", "user_text_head", "assistant_head", "command", "title_head", "title", "summary", "status_detail",
  "message", "method", "name", "tool", "path", "client_name", "value"];
function evPreview(e) {
  const a = e.attrs || {};
  for (const k of HEAD_ATTRS) if (a[k] != null && String(a[k]).trim()) return { k, v: String(a[k]) };
  return null;
}
function parsedBox(right, prod, sel) {
  const p = R.parsed;
  const F = R.pf || (R.pf = { events: new Set(), rcOnly: false, q: "", open: null, limit: 150 });
  const head = h("header", null, h("strong", null, "해석 보기"), h("span", { class: "muted small" }, p ? `사건 ${p.count}건` : ""));
  const body = h("div", { class: "view-body parsed" });
  const box = h("section", { class: "view-box" }, head, body);
  if (!p || !p.events.length) {
    body.append(h("div", { class: "muted", style: "padding:14px" }, "이 파일에서 나온 사건이 없습니다. 원본 보기에서 내용을 확인하세요."));
    return box;
  }
  head.append(tzButton(() => drawViewer(right, prod, sel)));
  // 사건 종류: 묶음 순서 → 개수 순
  const types = new Map();
  for (const e of p.events) {
    const t = types.get(e.event) || { event: e.event, label: e.label || e.event, group: e.group || "기타", n: 0, rc: 0 };
    t.n += 1; if (e.rc) t.rc += 1; types.set(e.event, t);
  }
  const order = p.groups || Object.keys(GROUP_CLS);
  const tlist = [...types.values()].sort((a, b) => order.indexOf(a.group) - order.indexOf(b.group) || b.n - a.n);
  const chips = h("div", { class: "fchips", role: "group", "aria-label": "사건 종류로 거르기" });
  const list = h("div", { class: "ev-list" });
  const count = h("span", { class: "muted small" });
  const q = h("input", { type: "search", class: "txt", placeholder: "내용·키 값 검색", value: F.q, "aria-label": "사건 검색",
    oninput: (ev) => { F.q = ev.target.value; F.limit = 150; drawList(); } });
  const drawChips = () => {
    clear(chips).append(h("button", { type: "button", class: "fchip all", "aria-pressed": F.events.size ? "false" : "true",
      onclick: () => { F.events.clear(); F.limit = 150; drawChips(); drawList(); } }, "전체 ", h("b", null, String(p.count))),
    ...tlist.map((t) => h("button", { type: "button", class: "fchip " + (GROUP_CLS[t.group] || "g-etc"), title: `${t.group} · ${t.event}`,
      "aria-pressed": F.events.has(t.event) ? "true" : "false",
      onclick: () => { if (F.events.has(t.event)) F.events.delete(t.event); else F.events.add(t.event); F.limit = 150; drawChips(); drawList(); } },
      h("i", { class: "fdot" }), t.label, " ", h("b", null, String(t.n)))));
  };
  const match = (e) => {
    if (F.events.size && !F.events.has(e.event)) return false;
    if (F.rcOnly && !e.rc) return false;
    if (!F.q) return true;
    const ql = F.q.toLowerCase();
    return [e.label, e.event, e.loc, JSON.stringify(e.keys || {}), JSON.stringify(e.attrs || {})].some((x) => String(x || "").toLowerCase().includes(ql));
  };
  const card = (e) => {
    const pv = evPreview(e), open = F.open === e.eid;
    const keys = Object.entries(e.keys || {}).filter(([, v]) => v);
    const c = h("article", { class: "ev-card " + (GROUP_CLS[e.group] || "g-etc") + (open ? " open" : "") + (e.rc ? " rc" : ""), tabindex: 0,
      "aria-expanded": open ? "true" : "false",
      onclick: (ev) => { if (ev.target.closest("button, a, input")) return; F.open = open ? null : e.eid; drawList(); },
      onkeydown: (ev) => { if (ev.key === "Enter" && ev.target === ev.currentTarget) { F.open = open ? null : e.eid; drawList(); } } },
      h("div", { class: "ev-top" },
        h("span", { class: "ev-ts mono" }, e.ts_utc ? fmtTs(e.ts_utc) : "시각 없음"),
        h("span", { class: "ev-grp" }, e.group || "기타"),
        h("span", { style: "flex:1" }),
        h("button", { type: "button", class: "btn small", title: "원본 보기에서 이 위치로 이동", onclick: () => jumpParsed(right, prod, sel, e) }, e.loc ? "원본 " + e.loc : "원본으로")),
      h("div", { class: "ev-title" }, h("strong", null, e.label || e.event), h("span", { class: "mono muted small" }, " " + e.event + (e.raw_kind ? " / " + e.raw_kind : ""))),
      pv ? h("div", { class: "ev-preview" }, h("span", { class: "muted small" }, pv.k + " "), pv.v.length > 220 ? pv.v.slice(0, 220) + "…" : pv.v) : null,
      keys.length ? h("div", { class: "ev-keys" }, keys.slice(0, open ? 20 : 4).map(([k, v]) => h("span", { class: "kchip", title: `${k}: ${v}` }, h("span", { class: "k" }, KEY_KO[k] || k), h("span", { class: "mono" }, String(v).length > 28 && !open ? String(v).slice(0, 28) + "…" : String(v))))) : null);
    if (open) {
      const a = Object.entries(e.attrs || {});
      c.append(h("div", { class: "ev-detail" },
        e.meaning ? h("p", { class: "ev-meaning" }, e.meaning.text, (e.meaning.basis || []).length ? h("span", { class: "muted small" }, " 근거: " + e.meaning.basis.join(", ")) : null) : null,
        h("dl", { class: "kv ev-kv" },
          h("dt", null, "원래 시각 값"), h("dd", { class: "mono" }, (e.ts_raw || "-") + (e.ts_basis ? `  (${e.ts_basis})` : "")),
          h("dt", null, "파서"), h("dd", { class: "mono" }, e.source_type || "-"),
          ...a.flatMap(([k, v]) => [h("dt", { class: "mono" }, k), h("dd", { class: "mono" }, String(v))])),
        a.length ? null : h("p", { class: "muted small" }, "속성이 없습니다.")));
    }
    return c;
  };
  const drawList = () => {
    const use = p.events.filter(match);
    count.textContent = use.length === p.count ? `${p.count}건 모두 표시` : `${use.length} / ${p.count}건`;
    clear(list);
    if (!use.length) { list.append(h("div", { class: "muted", style: "padding:14px" }, "조건에 맞는 사건이 없습니다.")); return; }
    list.append(...use.slice(0, F.limit).map(card));
    if (use.length > F.limit) list.append(h("button", { type: "button", class: "btn more", onclick: () => { F.limit += 300; drawList(); } }, `${use.length - F.limit}건 더 보기`));
  };
  body.append(chips, h("div", { class: "ev-ctl" }, q, count), list);
  drawChips(); drawList();
  return box;
}
function jumpParsed(right, prod, sel, e) {
  if (e.line) { R.line = String(e.line); R.offset = 0; }
  else if (e.row) { const t = /^([^:]+):rowid=/.exec(e.loc); if (t) R.table = t[1]; R.offset = Math.max(0, e.row - 6); R.rowid = e.row; R.line = ""; }
  else { toast("이 사건의 위치(" + e.loc + ")는 줄 번호가 아니어서 원본의 앞부분을 보여 줍니다"); R.line = ""; R.offset = 0; }
  loadRaw(right, prod, sel);
}
function tzButton(after) {
  return h("button", { class: "btn", type: "button", title: "시각 표시 전환", onclick: () => { S.tz = S.tz === "UTC" ? "KST" : "UTC"; after(); } }, "시각: " + S.tz);
}

// ref("태그:경로:위치") → 색인 항목과 위치
function normRel(x) { return x.replace(/\\/g, "/").toLowerCase(); }
function parseRef(ref, entries) {
  ref = ref.replace(/^[WA] /, "");
  const i = ref.indexOf(":");
  if (i < 0) return null;
  const tag = ref.slice(0, i), rest = normRel(ref.slice(i + 1));
  let best = null;
  for (const e of entries) {
    if (e.tag !== tag) continue;
    const key = normRel(e.member ? e.parent + ":" + e.member.split("/").pop() : e.rel);
    if (rest === key || rest.startsWith(key + ":") || rest.startsWith(key + "#")) { if (!best || key.length > best.key.length) best = { e, key }; }
  }
  if (!best) return null;
  return { entry: best.e, loc: ref.slice(i + 1).slice(best.key.length).replace(/^[:#]/, "") };
}
async function openRef(prod, ref, locOverride) {
  const from4 = S.stage === 4;
  const idx = await guard(() => getIndex(prod));
  if (!idx) return;
  const m = parseRef(ref, idx.entries) || (locOverride && parseRef(ref + ":" + locOverride, idx.entries));
  if (!m) { toast("색인에서 원본 파일을 찾지 못했습니다: " + ref, true); return; }
  const t = /^([^:]+):rowid=(\d+)/.exec(m.loc);
  S.sel = { prod, tag: m.entry.tag, rel: m.entry.rel, entry: m.entry, loc: m.loc, table: t ? t[1] : "", rowid: t ? t[2] : "" };
  if (t) S.sel.line = "";
  S.fromRc = from4 ? { loc: m.loc } : null;
  S.prodSel[3] = prod; S.stage = 3; S.fitArt = true; render();
}

// ------------------------------------------------------------------ ④ 원격제어 분석
async function viewRc(v) {
  const list = prodsAnalyzed("has_rc").filter((p) => selAgents().includes(p));
  if (!list.length) {
    v.append(concl("아직 원격제어 분석 결과가 없습니다. 분석을 실행하세요.", "분석 방식은 증거에 따라 자동으로 정해집니다. PC 증거만 있으면 PC 분석, 휴대폰 증거만 있으면 휴대폰 분석, 둘 다 있으면 교차 분석을 합니다.", null), analysisBar(),
      empty("분석 결과 없음", "②를 마친 뒤 위의 '분석 실행'을 누르세요."));
    return;
  }
  v.append(productPicker(4, list));
  const prod = S.prodSel[4];
  const rc = S.rc[prod] || (S.rc[prod] = await api(`/api/case/${S.caseId}/rc/${prod}`));
  const sm = rc.summary;
  const mt = MODE_TXT[rc.mode] || [rc.mode, ""];
  const lv = (rc.levels && rc.levels.levels) || [];
  const claim = (n) => (lv.find((x) => x.level === n) || {}).claim || "";
  // 수준 5 는 근거 단위(기기 쌍, 프롬프트 단위, 연결 단위)를 함께 보여 준다. 기기 쌍만 있으면 입력별 기기는 미정이다
  const l5 = lv.find((x) => x.level === 5) || {};
  const u5 = (l5.units || []).filter((u) => !/보조|종류/.test(u));
  const lvTxt = (n) => n === 5 && u5.length ? `${n}: ${u5.join(", ")}` : String(n);
  let text;
  if (rc.mode === "mobile_only") {
    const mo = rc.mobile_only || {};
    text = `휴대폰 기록에서 제어한 PC ${(mo.controlled_hosts || []).length}대와 원격 활동 구간 ${(mo.activity_windows || []).length}개를 확인했습니다. 프롬프트 내용과 PC에서 실행된 작업은 알 수 없습니다.`;
  } else {
    text = sm.exercised ? `${PNAME[prod]} 원격 제어를 실제로 사용했습니다. 입력 ${sm.total_inputs}건 중 ${sm.remote_inputs}건이 원격 입력입니다(증거 수준 ${lvTxt(sm.max_level)}).`
      : sm.capable ? `${PNAME[prod]} 원격 제어를 쓸 수 있는 상태였지만, 원격 입력은 확인되지 않았습니다.` : `${PNAME[prod]} 원격 제어를 쓸 수 있었거나 사용했다는 근거를 찾지 못했습니다.`;
  }
  if (rc.mode !== "mobile_only" && rc.levels) text += ` 원격 입력 ${sm.remote_inputs}건 중 보낸 기기를 특정한 입력은 ${sm.attributed_inputs}건입니다.`;
  v.append(concl(text, null, h("div", null, lv.map((x) => h("div", null, h("span", { class: "chip " + (x.status === "established" ? "ok" : "no") }, x.status === "established" ? "입증" : "미입증"), ` 수준 ${x.level}: ${x.claim}`,
    h("div", { class: "muted small" }, (x.evidence || []).slice(0, 4).join(" / ")),
    x.units ? h("div", { class: "muted small" }, "근거 단위: " + (x.units.join(", ") || "없음") + ` · 원격 입력 ${x.remote_inputs ?? 0}건 중 기기 특정 ${x.attributed_inputs ?? 0}건`) : null)))));
  v.append(h("div", { class: "mode-banner" }, h("span", { class: "chip mode" }, "분석 방식: " + mt[0]), " ", mt[1]));
  if (rc.levels) {
    v.append(h("div", { class: "verdict-card" },
      stat("원격 제어 가능 상태", sm.capable ? "있음" : "확인 안 됨"), stat("원격 제어 사용", sm.exercised ? "있음" : "확인 안 됨"),
      stat("원격 입력 / 전체", `${sm.remote_inputs} / ${sm.total_inputs}`), stat("기기 특정", `${sm.attributed_inputs} / ${sm.remote_inputs}`), stat("보낸 기기", sm.controlling_devices.map(devName).join(", ") || "확인 안 됨"),
      h("div", { class: "stat lvl-stat" }, h("div", { class: "k" }, term("증거 수준"), " (입증된 최고)"),
        h("div", { class: "lvl-line" }, h("span", { class: "v" }, String(sm.max_level)), h("span", { class: "lvl-claim", title: claim(sm.max_level) }, claim(sm.max_level))),
        sm.max_level === 5 && u5.length ? h("div", { class: "muted small" }, `근거: ${u5.join(", ")}` + (sm.attributed_inputs ? "" : " (입력별 기기는 미확인)")) : null,
        h("div", { class: "muted small" }, `PC 기록만으로는 수준 ${sm.max_level_host_only}`))));
  }
  // 세부 결과는 한 화면에 늘어놓지 않고 세부 탭으로 나눈다. 고른 탭은 제품별로 기억한다
  const tabs = [];
  const nSess = (rc.sessions || []).filter((x) => (x.cids || []).length).length;
  if (rc.verdicts) tabs.push({ key: "sess", name: "세션별 프롬프트", n: nSess ? `세션 ${nSess}` : `${sm.total_inputs}건`, make: () => promptsBySession(rc, prod) });
  const phoneTh = phoneThreadsOf(rc);
  if (nSess || phoneTh.length) tabs.push({ key: "chat", name: "대화 보기", make: () => chatView(rc, prod) });
  if (rc.verdicts && rc.behaviors) tabs.push({ key: "doings", name: "원격 입력이 한 일", n: `${sm.remote_inputs}건`, make: () => remoteDoingsTable(rc, prod) });
  tabs.push({ key: "inds", name: "원격 지표 위치", make: () => rcIndicatorsView(prod) });
  if (rc.lifecycle) tabs.push({ key: "life", name: "수명주기 타임라인", n: Array.isArray(rc.lifecycle) ? `${rc.lifecycle.length}건` : "", make: () => lifecycleView(rc.lifecycle, prod, rc) });
  if (rc.mode === "cross" && rc.crossdev) tabs.push({ key: "cross", name: "교차분석", make: () => crossView(rc, prod) });
  if (rc.mobile_only) tabs.push({ key: "mobile", name: "휴대폰 단독 사실", make: () => mobileView(rc.mobile_only, prod) });
  if (rc.combo_compare) tabs.push({ key: "combo", name: "증거 조합 비교", make: () => comboView(rc.combo_compare) });
  tabs.push({ key: "events", name: "통합 타임라인", make: () => h("div", { id: "evbox" }), after: () => loadEvents(prod) });
  S.rcTab = S.rcTab || {};
  if (!tabs.some((t) => t.key === S.rcTab[prod])) S.rcTab[prod] = (tabs.find((t) => t.key === (rc.mode === "mobile_only" ? "mobile" : "sess")) || tabs[0]).key;
  const panel = h("div", { class: "subpanel fill", role: "tabpanel" });
  const bar = h("div", { class: "subtabs", role: "tablist", "aria-label": "원격제어 분석 세부 결과" });
  const show = (key, scroll) => {
    S.rcTab[prod] = key;
    const t = tabs.find((x) => x.key === key);
    for (const b of bar.children) b.setAttribute("aria-selected", b.dataset.key === key ? "true" : "false");
    clear(panel).append(t.make());
    if (t.after && panel.isConnected) t.after();
    if (scroll && bar.getBoundingClientRect().top < 0 + (parseInt(getComputedStyle(document.documentElement).getPropertyValue("--top-h")) || 0)) bar.scrollIntoView({ block: "start" });
  };
  bar.append(...tabs.map((t) => h("button", { type: "button", role: "tab", class: "subtab", "data-key": t.key, "aria-selected": "false",
    onclick: () => show(t.key, true),
    onkeydown: (ev) => { const i = tabs.indexOf(t), d = ev.key === "ArrowRight" ? 1 : ev.key === "ArrowLeft" ? -1 : 0;
      if (d) { const nx = tabs[(i + d + tabs.length) % tabs.length]; show(nx.key, false); bar.querySelector(`[data-key="${nx.key}"]`).focus(); } } },
    t.name, t.n ? h("span", { class: "subtab-n" }, t.n) : null)));
  v.append(bar, panel);
  show(S.rcTab[prod], false);
  const cur = tabs.find((x) => x.key === S.rcTab[prod]);
  if (cur.after) v.afterAttach = cur.after;
}
// ------------------------------------------------------------------ 대화 보기
// 세션·스레드 본문을 앱의 대화창처럼 다시 보인다. 사람 입력에는 판정(휴대폰·PC)을 붙이고, 도구 호출은 카드로 접어 둔다
function phoneThreadsOf(rc) {
  return ((rc.crossdev || {}).phone_threads || (rc.mobile_only || {}).remote_threads || []).filter((t) => t.thread);
}
function openChat(prod, session, cid, src) {
  S.chatSel = S.chatSel || {}; S.chatSel[prod] = (src || "pc") + ":" + session; S.chatFocus = cid || null;
  S.rcTab = S.rcTab || {}; S.rcTab[prod] = "chat";
  $("#modal-root").replaceChildren();
  if (S.stage !== 4) { S.stage = 4; }
  render();
}
// 마크다운 일부(코드 블록, 제목, 목록, 굵게, 인라인 코드)만 DOM 으로 옮긴다. HTML 은 해석하지 않는다
function mdLite(text) {
  const box = h("div", { class: "md" });
  const inline = (line) => {
    const out = []; const re = /(`[^`]+`|\*\*[^*]+\*\*)/g; let last = 0, m;
    while ((m = re.exec(line))) {
      if (m.index > last) out.push(line.slice(last, m.index));
      out.push(m[0].startsWith("`") ? h("code", null, m[0].slice(1, -1)) : h("strong", null, m[0].slice(2, -2)));
      last = m.index + m[0].length;
    }
    if (last < line.length) out.push(line.slice(last));
    return out;
  };
  const parts = String(text || "").split(/^```[^\n]*\n?/m);
  parts.forEach((part, i) => {
    if (i % 2 === 1) { box.append(h("pre", { class: "md-code" }, part.replace(/\n$/, ""))); return; }
    let list = null, tbl = null;
    for (const raw of part.split("\n")) {
      const line = raw.replace(/\s+$/, "");
      // 마크다운 표: '|' 로 시작하고 끝나는 줄을 모아 표로 만든다(구분 줄 |---| 은 건너뛴다)
      if (/^\s*\|.*\|\s*$/.test(line)) {
        const cells = line.trim().slice(1, -1).split("|").map((c) => c.trim());
        if (cells.every((c) => /^:?-{2,}:?$/.test(c))) continue;
        list = null;
        if (!tbl) { tbl = h("tbody"); box.append(h("div", { class: "tw md-tw" }, h("table", null, h("thead", null, h("tr", null, cells.map((c) => h("th", null, inline(c))))), tbl))); continue; }
        tbl.append(h("tr", null, cells.map((c) => h("td", null, inline(c)))));
        continue;
      }
      tbl = null;
      const hm = /^(#{1,4})\s+(.*)$/.exec(line), lm = /^\s*(?:[-*]|\d+[.)])\s+(.*)$/.exec(line);
      if (lm) { if (!list) { list = h(/^\s*\d/.test(line) ? "ol" : "ul"); box.append(list); } list.append(h("li", null, inline(lm[1]))); continue; }
      list = null;
      if (hm) box.append(h("div", { class: "md-h" }, inline(hm[2])));
      else if (line.trim()) box.append(h("p", null, inline(line)));
    }
  });
  return box;
}
function chatView(rc, prod) {
  const box = h("div", { class: "chat-wrap" });
  const sess = (rc.sessions || []).filter((g) => (g.cids || []).length);
  const phones = phoneThreadsOf(rc);
  S.chatSel = S.chatSel || {};
  const sid = (g) => (g.cli_session || [])[0] || (g.thread || [])[0];
  const opts = sess.map((g) => ({ v: "pc:" + sid(g), t: `PC · ${(g.title || "(제목 없음)").slice(0, 64)} · 입력 ${g.cids.length}` }))
    .concat(phones.map((t) => ({ v: "phone:" + t.thread, t: `휴대폰 캐시 · ${(t.title || "(제목 없음)").slice(0, 60)} · 턴 ${t.turn_count || 0}` })));
  if (!opts.some((o) => o.v === S.chatSel[prod])) S.chatSel[prod] = opts[0].v;
  S.chatOpt = S.chatOpt || { tools: true, system: false, thinking: false };
  S.chatFile = S.chatFile || {};
  const O = S.chatOpt;
  const area = h("div", { class: "chat" });
  const sel = h("select", { class: "sel", "aria-label": "세션", onchange: (e) => { S.chatSel[prod] = e.target.value; S.chatFile[prod] = 0; load(); } },
    opts.map((o) => h("option", { value: o.v, selected: o.v === S.chatSel[prod] }, o.t)));
  const fileSel = h("span");
  const bar = h("div", { class: "chat-bar" }, h("strong", null, "세션"), sel, fileSel, h("span", { style: "flex:1" }),
    toggleChip("도구 호출", O.tools, (v) => { O.tools = v; draw(); }),
    toggleChip("시스템 메시지", O.system, (v) => { O.system = v; draw(); }),
    toggleChip("추론", O.thinking, (v) => { O.thinking = v; draw(); }));
  const headLine = h("div", { class: "chat-head muted small" });
  box.append(bar, headLine, area);
  let data = null;
  const ref = (line) => data.source === "phone" ? `${data.file.tag}:${data.file.rel}:${data.file.loc}` : `${data.file.tag}:${data.file.rel}:L${line}`;
  const src = (line) => line == null ? null : h("button", { type: "button", class: "linkbtn chat-src", title: data.source === "phone" ? "원본에서 이 캐시 행 보기" : "원본에서 이 줄 보기",
    onclick: () => openRef(prod, ref(line)) }, data.source === "phone" ? `항목 ${line + 1}` : "L" + line);
  const imgs = (line, n) => {
    if (!n) return null;
    const holder = h("div", { class: "chat-imgs" });
    const btn = h("button", { type: "button", class: "btn small", onclick: () => guard(async () => {
      btn.disabled = true; btn.textContent = "불러오는 중…";
      for (let i = 0; i < n; i++) {
        const r = await api(`/api/case/${S.caseId}/conv_image/${prod}?` + new URLSearchParams({ tag: data.file.tag, rel: data.file.rel, line, i }));
        holder.append(h("a", { href: r.data_url, target: "_blank", rel: "noopener", title: "새 탭에서 크게 보기" }, h("img", { src: r.data_url, alt: `화면 캡처 ${i + 1}`, loading: "lazy" })));
      }
      btn.remove();
    }) }, `화면 캡처 ${n}장 보기`);
    holder.append(btn);
    return holder;
  };
  const SRC_TXT = { remote: "원격 입력", local: "PC 입력", system: "시스템", undetermined: "판정 불가" };
  const draw = () => {
    clear(area);
    if (!data) return;
    let shown = 0;
    for (const m of data.messages) {
      if (m.role === "tool" && !O.tools) continue;
      if (m.role === "system" && !O.system) continue;
      if (m.role === "thinking" && !O.thinking) continue;
      shown++;
      if (m.role === "turn") {
        const remote = /remote/.test(m.trigger || "");
        area.append(h("div", { class: "chat-turn" + (remote ? " remote" : "") }, h("span", null, `턴 시작${m.ts ? " · " + fmtTs(m.ts) : ""}` + (m.trigger ? ` · ${remote ? `원격에서 시작(${m.trigger})` : m.trigger === "composer" ? "PC 입력창에서 시작" : m.trigger}` : ""))));
      } else if (m.role === "user") {
        const v = m.verdict || {};
        const cls = v.source === "remote" ? "remote" : v.source === "local" ? "local" : "unk";
        area.append(h("div", { class: "msg user " + cls + (S.chatFocus && v.cid === S.chatFocus ? " focus" : ""), "data-cid": v.cid || "" },
          h("div", { class: "msg-meta" }, v.label ? h("strong", null, v.label) : null,
            h("span", { class: "chip " + (cls === "unk" ? "undetermined" : cls) }, SRC_TXT[v.source] || "판정 없음"),
            v.device ? devChip(v.device) : v.device_type ? h("span", { class: "muted small" }, "종류: " + v.device_type) : null,
            m.ts ? h("span", { class: "muted small mono" }, fmtTs(m.ts)) : null, v.host ? h("span", { class: "muted small" }, "PC 기록 판정") : null, src(m.line)),
          h("div", { class: "bubble" }, h("div", { class: "msg-text" }, m.text), imgs(m.line, m.images))));
      } else if (m.role === "assistant") {
        area.append(h("div", { class: "msg bot" + (m.sidechain ? " side" : "") }, h("div", { class: "avatar" }, plogo(prod, "lg")),
          h("div", { class: "bot-body" }, h("div", { class: "msg-meta" }, h("strong", null, PNAME[prod]), m.sidechain ? h("span", { class: "chip cand" }, "하위 에이전트") : null,
            m.phase ? h("span", { class: "muted small" }, m.phase === "final_answer" ? "최종 답변" : m.phase === "commentary" ? "중간 안내" : m.phase) : null,
            m.ts ? h("span", { class: "muted small mono" }, fmtTs(m.ts)) : null, src(m.line)),
            h("div", { class: "bubble" }, mdLite(m.text)))));
      } else if (m.role === "tool") {
        const card = h("div", { class: "tool-card" + (m.error ? " err" : "") + (m.output == null ? " pending" : "") });
        const head = h("button", { type: "button", class: "tool-head", "aria-expanded": "false", onclick: () => {
          const o = head.getAttribute("aria-expanded") !== "true"; head.setAttribute("aria-expanded", o ? "true" : "false"); card.classList.toggle("open", o); body.hidden = !o;
        } }, h("i", { class: "tool-ico", "aria-hidden": "true" }), h("span", { class: "tool-name mono" }, m.name || "도구"),
          h("span", { class: "tool-sum mono" }, m.summary || ""),
          h("span", { class: "tool-state" }, m.output == null ? "결과 없음" : m.error ? "오류" : m.images ? `결과 · 화면 ${m.images}` : m.images_cut ? `결과 · 화면 ${m.images_cut}(잘림)` : "결과"));
        const body = h("div", { class: "tool-body", hidden: true },
          h("div", { class: "tool-sec" }, h("span", { class: "k" }, "입력 "), src(m.line)), h("pre", { class: "tool-io" }, m.input || "(없음)"),
          m.output != null ? [h("div", { class: "tool-sec" }, h("span", { class: "k" }, "출력 "), m.out_line ? src(m.out_line) : null), h("pre", { class: "tool-io" }, m.output || "(빈 출력)"), imgs(m.out_line, m.images)] : null,
          m.images_cut ? h("p", { class: "muted small" }, `화면 캡처 ${m.images_cut}장이 있었지만 휴대폰 캐시에 저장될 때 잘려서 볼 수 없습니다.`) : null);
        card.append(head, body);
        area.append(h("div", { class: "msg tool" + (m.sidechain ? " side" : "") }, card));
      } else if (m.role === "system") {
        area.append(h("div", { class: "msg sys" }, reveal(`시스템 메시지${m.kind ? " · " + m.kind : ""} · L${m.line}`, false, h("pre", { class: "tool-io" }, m.text))));
      } else if (m.role === "thinking") {
        area.append(h("div", { class: "msg think" }, h("span", { class: "muted small" }, "추론" + (m.text ? ": " : " (내용은 암호화되어 있음)")), m.text ? h("span", { class: "small" }, m.text) : null));
      }
    }
    if (!shown) area.append(h("div", { class: "muted", style: "padding:20px" }, "보일 메시지가 없습니다."));
    const f = S.chatFocus && area.querySelector(`.msg.user[data-cid="${S.chatFocus}"]`);
    if (f) requestAnimationFrame(() => f.scrollIntoView({ block: "center" }));
  };
  const load = () => guard(async () => {
    clear(area).append(h("div", { class: "muted", style: "padding:20px" }, "대화를 불러오는 중…"));
    const fi = S.chatFile[prod] || 0;
    const [srcKind, ...rest] = S.chatSel[prod].split(":");
    data = await api(`/api/case/${S.caseId}/conversation/${prod}?` + new URLSearchParams({ session: rest.join(":"), file: fi, source: srcKind }));
    clear(fileSel);
    if (data.files.length > 1) fileSel.append(h("select", { class: "sel", "aria-label": "대화 원본", onchange: (e) => { S.chatFile[prod] = Number(e.target.value); load(); } },
      data.files.map((f, i) => h("option", { value: i, selected: i === data.file_index }, f.main ? "주 대화" : "하위 에이전트 " + f.rel.split(/[\\/]/).pop()))));
    const c = data.counts;
    draw();
    headLine.textContent = (data.source === "phone" ? "휴대폰 원격 스레드 캐시(remote_threads.db)의 마지막 몇 턴입니다. 입력 출처는 캐시로 정하지 않고, 같은 턴의 PC 기록 판정을 붙였습니다. " : "") + (`원본 ${data.file.rel.split(/[\\/]/).pop()} · 사람 입력 ${c.user || 0} · 응답 ${c.assistant || 0} · 도구 호출 ${c.tool || 0}` + (c.system ? ` · 시스템 ${c.system}` : ""));
    headLine.title = `${data.file.tag}:${data.file.rel}`;
  });
  load();
  return box;
}
// ④ 원격 지표 위치: 정의 파일의 원격 지표가 적중한 곳과 원격 관련 사건의 위치. 위치를 누르면 ③ 원본 그 줄로 간다
function rcIndicatorsView(prod) {
  const box = h("div", null, h("p", { class: "muted" }, "원격 지표 위치를 불러오는 중…"));
  guard(async () => {
    const d = await api(`/api/case/${S.caseId}/rc_indicators/${prod}`);
    const sections = [...new Set(d.rows.map((r) => r.section))];
    S.indSec = S.indSec || {};
    const F = { sec: S.indSec[prod] || "", q: "" };
    const tbody = h("tbody");
    const count = h("span", { class: "muted small" });
    const draw = () => {
      const use = d.rows.filter((r) => (!F.sec || r.section === F.sec) && (!F.q || JSON.stringify(r).toLowerCase().includes(F.q)));
      count.textContent = `${use.length} / ${d.count}건`;
      clear(tbody).append(...use.slice(0, 1500).map((r) => h("tr", null,
        h("td", null, h("div", { class: "mono small", title: r.orig || (r.tag + ":" + r.rel) }, (r.orig || r.rel).split(/[\\/]/).pop()),
          h("div", { class: "muted small" }, (r.category || "") + (r.device ? ` · ${r.device === "W" ? "데스크톱" : "휴대폰"}` : ""))),
        h("td", null, r.loc ? h("button", { type: "button", class: "linkbtn mono small", title: "③ 원본에서 이 위치 보기", onclick: () => openRef(prod, `${r.tag}:${r.rel}:${r.loc}`) }, r.loc) : "-"),
        h("td", null, h("div", { class: "mono small ind-id" }, r.id || ""), r.candidate ? h("span", { class: "chip cand" }, "후보") : null,
          h("div", { class: "muted small" }, r.section || "")),
        h("td", { class: "small" }, r.meaning || "", r.text ? h("div", { class: "muted small mono" }, r.text.slice(0, 160)) : null))));
    };
    clear(box).append(
      h("p", { class: "muted small" }, "수집본 파일 가운데 정의 파일의 원격 지표가 나타난 곳과 원격 관련 사건이 나온 곳입니다. 위치를 누르면 ③ 아티팩트 분석의 원본 그 줄로 이동합니다."),
      h("div", { class: "ctl-row", style: "margin:4px 0 8px" },
        h("div", { class: "fchips" }, [["", "전체"], ...sections.map((x) => [x, x])].map(([k, t]) => h("button", { type: "button", class: "fchip" + (k ? "" : " all"), "aria-pressed": F.sec === k ? "true" : "false",
          onclick: (ev) => { F.sec = k; S.indSec[prod] = k; for (const b of ev.currentTarget.parentNode.children) b.setAttribute("aria-pressed", b === ev.currentTarget ? "true" : "false"); draw(); } },
          t, " ", h("b", null, String(k ? d.rows.filter((r) => r.section === k).length : d.count))))),
        h("input", { type: "search", class: "txt", placeholder: "지표·파일·의미 검색", style: "max-width:280px", oninput: (ev) => { F.q = ev.target.value.toLowerCase(); draw(); } }), count),
      d.rows.length ? h("div", { class: "tw" }, h("table", { class: "fixed-tbl" },
        h("colgroup", null, ["24%", "12%", "24%", "40%"].map((w) => h("col", { style: `width:${w}` }))),
        h("thead", null, h("tr", null, ["파일", "위치", "지표", "의미"].map((t) => h("th", null, t)))), tbody))
        : h("p", { class: "muted" }, "원격 지표가 나타난 위치가 없습니다."));
    draw();
  });
  return box;
}
function stat(k, val) { return h("div", { class: "stat" }, h("div", { class: "k" }, k), h("div", { class: "v" }, val)); }

// 분석 구간: 프롬프트 첫~마지막 시각 앞뒤 30분. 프롬프트가 없으면 사건이 가장 몰린 구간(전체의 60%를 담는 최단 구간).
function analysisRange(rc, ts) {
  const MARGIN = 30 * 60e3;
  const pt = ((rc.matrix || []).map((m) => Date.parse(m.enqueue_utc)).filter((t) => !isNaN(t))).sort((a, b) => a - b);
  if (pt.length) return { t0: pt[0] - MARGIN, t1: pt[pt.length - 1] + MARGIN, basis: "프롬프트 구간 앞뒤 30분" };
  const t = ts.map((x) => Date.parse(x.ts_utc)).sort((a, b) => a - b);
  const need = Math.max(1, Math.ceil(t.length * 0.6));
  let best = [t[0], t[t.length - 1]];
  for (let i = 0; i + need - 1 < t.length; i++) if (t[i + need - 1] - t[i] < best[1] - best[0]) best = [t[i], t[i + need - 1]];
  return { t0: best[0] - MARGIN, t1: best[1] + MARGIN, basis: "사건 밀집 구간 앞뒤 30분" };
}
const LC_STAGES = ["설정·대기", "등록·페어링", "세션 생성·연결", "연결 유지", "종료·해제"];
function lifecycleView(lc, prod, rc) {
  const ts = lc.map((x, i) => Object.assign({ i }, x)).filter((x) => x.ts_utc && !isNaN(Date.parse(x.ts_utc)));
  if (!ts.length) return empty("수명주기 사건이 없습니다", "설정 켬, 등록, 페어링, 세션, 해제 기록을 찾지 못했습니다.");
  const ar = analysisRange(rc, ts);
  const allT0 = Math.min(...ts.map((x) => Date.parse(x.ts_utc))), allT1 = Math.max(...ts.map((x) => Date.parse(x.ts_utc)));
  const full = !!S.lcAll;
  const t0 = full ? allT0 : ar.t0, t1 = full ? allT1 : ar.t1;
  const span = Math.max(1, t1 - t0);
  const inR = (x) => { const t = Date.parse(x.ts_utc); return t >= t0 && t <= t1; };
  const shown = ts.filter(inR), outside = ts.length - shown.length;
  const pos = (t) => 3 + 94 * (Date.parse(t) - t0) / span;
  const wrap = h("div", { class: "tl-wrap" });
  const tipBox = h("div", { class: "tl-tip", role: "tooltip", hidden: true });
  const listRows = {};
  const setHi = (i, on, dot) => {
    if (listRows[i]) listRows[i].classList.toggle("hi", on);
    if (dot) dot.classList.toggle("hi", on);
    if (on && listRows[i]) { const box = listRows[i].closest(".lc-list"); if (box) { const r = listRows[i].offsetTop; if (r < box.scrollTop || r > box.scrollTop + box.clientHeight - 30) box.scrollTop = Math.max(0, r - 40); } }
  };
  const showTip = (x, dot) => {
    clear(tipBox).append(h("div", null, h("strong", null, x.label)), h("div", { class: "mono" }, `${fmtTs(x.ts_utc)} ${tzLabel()}`),
      h("div", null, "단계: ", LC_STAGES[(x.stage || 4) - 1], " · 기기: ", devName(x.device)),
      x.detail && Object.keys(x.detail).length ? h("div", null, "내용: " + JSON.stringify(x.detail)) : null,
      h("div", { class: "muted mono" }, "근거: " + x.ref));
    tipBox.hidden = false;
    const wr = wrap.getBoundingClientRect(), dr = dot.getBoundingClientRect();
    let left = dr.left - wr.left + 10;
    if (left + 360 > wr.width) left = Math.max(0, wr.width - 360);
    tipBox.style.left = left + "px"; tipBox.style.top = (dr.bottom - wr.top + 6) + "px";
  };
  // 가로축은 시각, 세로 줄은 수명주기 단계(위에서 아래로 진행 순서), 점 모양은 기기(동그라미 PC, 마름모 휴대폰)
  const prompts = (rc.matrix || []).map((m) => m.enqueue_utc).filter((t) => t && !isNaN(Date.parse(t)) && Date.parse(t) >= t0 && Date.parse(t) <= t1);
  const d0 = fmtTs(new Date(t0).toISOString()).slice(0, 10), d1 = fmtTs(new Date(t1).toISOString()).slice(0, 10);
  const sameDay = d0 === d1;
  const inner = h("div", { class: "tl-inner" });
  const axis = h("div", { class: "tl-plot tl-axis" });
  for (let i = 0; i <= 6; i++) { const t = new Date(t0 + span * i / 6).toISOString(); axis.append(h("span", { style: `left:${3 + 94 * i / 6}%` }, fmtTs(t).slice(sameDay ? 11 : 5, 16))); }
  inner.append(h("div", { class: "tl-row tl-axisrow" }, h("div", { class: "tl-lab muted small" }, `시각(${tzLabel()})`, sameDay ? h("div", null, d0) : null), axis));
  LC_STAGES.forEach((name, si) => {
    const mine = shown.filter((y) => (y.stage || 4) === si + 1).sort((a, b) => Date.parse(a.ts_utc) - Date.parse(b.ts_utc));
    const plot = h("div", { class: "tl-plot" }, prompts.map((t) => h("i", { class: "tl-pmark", style: `left:${pos(t)}%` })));
    const lanes = [];
    for (const x of mine) {
      const px = pos(x.ts_utc);
      let k = lanes.findIndex((lx) => px - lx > 1.3);
      if (k < 0) { k = lanes.length; lanes.push(-99); }
      lanes[k] = px;
      const dot = h("button", { class: "dot " + x.device, type: "button", style: `left:${px}%;top:${10 + k * 14}px`, "aria-label": `${fmtTs(x.ts_utc)} ${x.label}`, dataset: { i: String(x.i) }, onclick: () => openRef(prod, x.ref) });
      dot.addEventListener("mouseenter", () => { showTip(x, dot); setHi(x.i, true, dot); });
      dot.addEventListener("focus", () => { showTip(x, dot); setHi(x.i, true, dot); });
      const off = () => { tipBox.hidden = true; setHi(x.i, false, dot); };
      dot.addEventListener("mouseleave", off); dot.addEventListener("blur", off);
      plot.append(dot);
    }
    const row = h("div", { class: "tl-row" + (mine.length ? "" : " tl-none") },
      h("div", { class: "tl-lab" }, h("span", { class: "tl-no" }, String(si + 1)), name, h("span", { class: "muted small" }, ` ${mine.length}`)), plot);
    row.style.height = (20 + Math.max(1, lanes.length) * 14) + "px";
    inner.append(row);
  });
  const legend = h("div", { class: "tl-legend muted small" },
    h("span", null, h("i", { class: "lg-dot W" }), "데스크톱(PC)"), h("span", null, h("i", { class: "lg-dot A" }), "휴대폰"),
    h("span", null, h("i", { class: "lg-pmark" }), `프롬프트 입력 시각(${prompts.length}건)`));
  const rangeNote = full ? `전체 기간(${fmtTs(new Date(allT0).toISOString()).slice(0, 16)} ~ ${fmtTs(new Date(allT1).toISOString()).slice(0, 16)})`
    : `분석 구간 ${fmtTs(new Date(t0).toISOString()).slice(0, 10)}(${ar.basis})`;
  const tlist = h("div", { class: "lc-list tw" }, h("table", null, h("thead", null, h("tr", null, [`시각(${tzLabel()})`, "기기", "사건", "내용", "근거"].map((t) => h("th", null, t)))),
    h("tbody", null, ts.map((x) => {
      const tr = h("tr", { class: "clickable" + (inR(x) ? "" : " out"), onclick: () => openRef(prod, x.ref) }, h("td", null, tsEl(fmtTs(x.ts_utc)), inR(x) ? null : h("div", { class: "muted small" }, "범위 밖")), h("td", null, devChip(x.device)), h("td", null, x.label),
        h("td", { class: "small", title: JSON.stringify(x.detail || {}) }, JSON.stringify(x.detail || {}).slice(0, 90)), h("td", null, cut(x.ref, "w-lg")));
      tr.addEventListener("mouseenter", () => { tr.classList.add("hi"); const d = $(`.dot[data-i="${x.i}"]`, wrap); if (d) d.classList.add("hi"); });
      tr.addEventListener("mouseleave", () => { tr.classList.remove("hi"); const d = $(`.dot[data-i="${x.i}"]`, wrap); if (d) d.classList.remove("hi"); });
      listRows[x.i] = tr;
      return tr;
    }))));
  wrap.append(h("div", { class: "tl" }, inner), tipBox);
  return h("div", null,
    h("div", { class: "filters" }, h("span", { class: "seg", role: "group", "aria-label": "시간축 범위" },
      h("button", { class: "btn", type: "button", "aria-pressed": full ? "false" : "true", onclick: () => { S.lcAll = false; render(); } }, "분석 구간"),
      h("button", { class: "btn", type: "button", "aria-pressed": full ? "true" : "false", onclick: () => { S.lcAll = true; render(); } }, "전체 기간")),
      h("span", { class: "muted small" }, `${rangeNote} · 표시 ${shown.length}건`), outside ? h("span", { class: "chip no", title: full ? "" : "'전체 기간'을 고르면 보입니다" }, `범위 밖 ${outside}건`) : null, tzButton(render)),
    legend, wrap, h("div", { class: "muted small" }, `가로축은 시각이고, 세로 줄은 수명주기 단계를 진행 순서대로 위에서 아래로 놓은 것입니다. 한 줄 안에서 점이 위아래로 나뉜 것은 시각이 가까운 점이 겹치지 않게 비켜 놓은 것일 뿐입니다. 점에 마우스를 올리면 설명이 나오고, 누르면 근거 원본으로 이동합니다.`),
    reveal(`사건 목록 ${ts.length}건${outside ? `(범위 밖 ${outside}건은 흐리게)` : ""}`, true, tlist));
}

const LV_TXT = { direct: "직접 근거", cross_device: "교차기기 근거", circumstantial: "정황", context: "맥락" };
const FSTATUS = { applied: "적용", not_met: "불성립", not_applicable: "적용 불가" };
const LV_TAG = { direct: "직접", cross_device: "교차", circumstantial: "정황", context: "맥락" };
const CONCL_ARROW = { other_device_hint: "→다른 기기 입력 정황(추론)", remote: "→원격", local: "→PC", session_remote_input: "→세션에 원격 입력", host_presence: "→PC 앞 사용자", system: "→시스템" };
// 근거 규칙: 짧은 이름을 보이고 ID 는 마우스 올림으로, 근거 단계에 따라 글자 모양을 달리한다
function ruleChips(findings, rmap) {
  const order = { direct: 0, cross_device: 1, circumstantial: 2, context: 3 };
  const fs = findings.slice().sort((a, b) => (order[a.level] ?? 9) - (order[b.level] ?? 9));
  return h("span", { class: "rule-list" }, fs.map((f) => {
    const r = rmap[f.rule] || {};
    const cand = f.candidate || r.candidate;
    // 규칙 이름만 보이면 근거가 '있다'로 읽히므로, 그 규칙이 가리킨 결론과 실제 관찰(detail)을 함께 보인다(메인 검토)
    const to = CONCL_ARROW[f.conclusion] || "";
    return h("span", { class: "rule lv-" + (f.level || r.level || "x") + (f.conclusion ? " to-" + f.conclusion : ""),
                       title: `${f.rule} · ${LV_TXT[f.level || r.level] || f.level || ""}${cand ? " · 후보 규칙(의미 확인 전)" : ""}${f.detail ? "\n관찰: " + f.detail : ""}` },
      h("span", { class: "lv-tag" }, LV_TAG[f.level || r.level] || "-"), r.short || f.rule, to ? h("span", { class: "rule-to" }, to) : null, cand ? h("span", { class: "chip cand" }, "후보") : null);
  }));
}
// 프롬프트 상세 팝업. 이전·다음 버튼으로 같은 표의 앞뒤 프롬프트로 넘어간다
function promptDialog(rc, prod, i) {
  const vs = rc.verdicts.verdicts, mx = Object.fromEntries((rc.matrix || []).map((mm) => [mm.cid, mm]));
  const x = vs[i], m = mx[x.cid] || {}, at = x.attribution || {};
  const det = h("div", null,
    h("dl", { class: "kv" }, h("dt", null, "시각"), h("dd", null, tsEl(fmtTs(m.enqueue_utc))), h("dt", null, "출처"), h("dd", null, chipSrc(x.source)),
      h("dt", null, "보낸 기기"), h("dd", null, verdictDev(x)), h("dt", null, "PC 단독 판정"), h("dd", null, chipSrc(x.host_source))),
    h("div", { class: "stage-grid" }, (m.cells || []).map((c) => h("div", { class: "stage" }, h("strong", null, { delivery: "전달", approval: "승인", execution: "실행", result: "결과" }[c.stage] || c.stage), " ",
          h("span", { class: "chip " + (c.value === "confirmed" ? "ok" : "no") }, STAGE_TXT[c.value] || c.value), c.device ? [" ", devChip(c.device)] : null, h("div", { class: "muted small" }, c.note || ""),
          h("div", { class: "refs" }, (c.refs || []).slice(0, 5).map((r) => h("button", { type: "button", class: "linkbtn", title: r, onclick: (ev) => { ev.stopPropagation(); $("#modal-root").replaceChildren(); openRef(prod, r); } }, shortRef(r))))))),
        h("div", { class: "small", style: "margin-top:6px" }, "판정 규칙: ", x.findings.map((f) => h("div", { class: "frule" + (f.status === "applied" ? "" : " off") + (f.level === "context" ? " ctx" : "") }, h("span", { class: "lv-tag" }, LV_TAG[f.level] || "-"), h("span", { class: "mono" }, f.rule), " ", h("span", { class: "muted" }, FSTATUS[f.status] || f.status), f.conclusion ? h("span", { class: "rule-to" }, " " + (CONCL_ARROW[f.conclusion] || "→" + f.conclusion)) : null, f.detail ? h("span", { class: "muted" }, ": " + f.detail) : null))),
        h("div", { class: "small" }, `확정 정도: ${(AGREE[x.agreement] || ["-"])[0]}` + ((x.agreement_rules || []).length ? ` (${x.agreement_rules.join(", ")})` : "") + ` · 기기 종류: ${x.device_type || "-"}`
          + (at.device ? ` · 기기 특정: ${at.device}, ${UNIT_TXT[at.unit] || at.unit || "-"}, 규칙 ${(at.rules || []).join(", ")}` : " · 기기 특정: 없음")),
        m.content_head ? h("p", { class: "mono" }, m.content_head) : null,
        behaviorSection(rc, prod, x.cid));
  const btns = [];
  if (i > 0) btns.push({ text: "이전 프롬프트", onclick: () => { promptDialog(rc, prod, i - 1); return false; } });
  if (i < vs.length - 1) btns.push({ text: "다음 프롬프트", onclick: () => { promptDialog(rc, prod, i + 1); return false; } });
  const ss = (rc.sessions || []).find((g) => (g.cids || []).includes(x.cid));
  if (ss) btns.unshift({ text: "대화에서 보기", onclick: () => { openChat(prod, (ss.cli_session || [])[0] || (ss.thread || [])[0], x.cid); } });
  btns.push({ text: "닫기", primary: true });
  modal(`프롬프트 ${x.label} (${i + 1}/${vs.length})`, det, btns, true);
}
// 행위 요약(behaviors.json): 명령 구간에서 호스트에 남은 행위를 범주별로 묶은 것
const BEH_SHOW = 8;
function behCmd(rc, cid) { return ((rc.behaviors || {}).commands || []).find((c) => c.cid === cid); }
function behaviorSection(rc, prod, cid) {
  const bh = rc.behaviors, c = bh && behCmd(rc, cid);
  if (!bh) return null;
  const box = h("div", { class: "beh" }, h("h3", null, "행위 요약"));
  const cats = bh.categories.filter((k) => c && c.categories[k.id]);
  if (!cats.length) { box.append(h("p", { class: "muted" }, "이 프롬프트 구간에서 잡힌 행위가 없습니다.")); return box; }
  box.append(h("div", { class: "beh-chips" }, cats.map((k) => h("span", { class: "chip beh" }, `${k.name} ${c.categories[k.id].count}`))));
  const link = (r) => h("button", { type: "button", class: "linkbtn", title: r, onclick: (ev) => { ev.stopPropagation(); $("#modal-root").replaceChildren(); openRef(prod, r); } }, shortRef(r));
  const row = (it) => h("tr", null, h("td", { class: "small" }, tsEl(fmtTs(it.ts))),
    h("td", { class: "small" }, it.sub ? [h("span", { class: "chip cand" }, "하위"), " "] : null, h("span", { class: "mono" }, it.summary),
      it.repeat > 1 ? " ×" + it.repeat : null, it.backup ? h("span", { class: "muted" }, " (이전 버전 백업 있음)") : null),
    h("td", { class: "refs" }, link(it.ref)));
  const tbl = (items) => h("div", { class: "tw" }, h("table", null, h("thead", null, h("tr", null, [`시각(${tzLabel()})`, "내용", "근거"].map((t) => h("th", null, t)))), h("tbody", null, items.map(row))));
  for (const k of cats) {
    const g = c.categories[k.id], head = g.items.slice(0, BEH_SHOW), rest = g.items.slice(BEH_SHOW);
    box.append(h("h4", { class: "beh-h" }, `${k.name} ${g.count}건`), tbl(head),
      rest.length ? (() => { const more = h("button", { type: "button", class: "btn more", onclick: () => { more.replaceWith(tbl(rest)); } }, `나머지 ${rest.length}건 더 보기`); return more; })() : null,
      g.truncated ? h("p", { class: "muted small" }, `개수는 ${g.count}건이고 항목은 앞 ${g.items.length}건만 싣습니다.`) : null);
  }
  box.append(h("p", { class: "muted small" }, "한 셸 명령이 설치·삭제·예약 작업에도 해당하면 그 범주에도 셉니다. 명령문과 경로는 앞 160자만 싣고, 토큰과 이메일은 가렸습니다."));
  return box;
}
// 원격 입력이 한 일: 원격 입력 프롬프트 x 범주 개수 표. 행을 누르면 그 프롬프트의 팝업이 열린다
function remoteDoingsTable(rc, prod) {
  const bh = rc.behaviors, vs = rc.verdicts.verdicts, mx = Object.fromEntries((rc.matrix || []).map((m) => [m.cid, m]));
  if (!bh) return null;
  const cats = bh.categories.filter((k) => k.id !== "other");
  const rows = [];
  vs.forEach((x, idx) => {
    if (x.source !== "remote") return;
    const c = behCmd(rc, x.cid), m = mx[x.cid] || {}, n = (c && c.counts) || {};
    rows.push(h("tr", { class: "clickable", title: "누르면 이 프롬프트의 행위 요약이 팝업으로 열립니다", onclick: () => promptDialog(rc, prod, idx) },
      h("td", null, tsEl(fmtTs(m.enqueue_utc)), h("div", { class: "muted small" }, x.label)),
      h("td", { class: "small", title: m.content_head || "" }, (m.content_head || "").slice(0, 40)),
      ...cats.map((k) => h("td", { class: "num" }, n[k.id] ? h("strong", null, String(n[k.id])) : h("span", { class: "muted" }, "-")))));
  });
  if (!rows.length) return h("p", { class: "muted" }, "원격 입력으로 판정된 프롬프트가 없습니다.");
  return h("div", null,
    h("p", { class: "muted small" }, "원격 입력으로 판정된 프롬프트가 호스트에서 한 일을 범주별 개수로 보입니다. 행을 누르면 그 프롬프트의 행위 요약이 팝업으로 열립니다. 한 명령이 설치·삭제 범주에도 들 수 있어 개수의 합은 도구 호출 수와 같지 않습니다."),
    h("div", { class: "tw" }, h("table", { class: "beh-tbl" }, h("thead", null, h("tr", null, [h("span", null, "시각 ", tzButton(render)), "본문 앞부분", ...cats.map((k) => k.name)].map((t) => h("th", null, t)))), h("tbody", null, rows))));
}
// 프롬프트를 세션(sessions.json 의 그룹) 단위로 보인다. 위에는 세션 카드, 아래에는 고른 세션의 프롬프트 표를 둔다
function promptsBySession(rc, prod) {
  const vs = rc.verdicts.verdicts, mx = Object.fromEntries((rc.matrix || []).map((m) => [m.cid, m]));
  const sess = (rc.sessions || []).filter((s) => (s.cids || []).length);
  if (!sess.length) return promptsTable(rc, prod, vs);
  const owner = {};
  sess.forEach((s) => s.cids.forEach((c) => { owner[c] = s; }));
  const loose = vs.filter((x) => !owner[x.cid]);
  const ts = (cids) => cids.map((c) => (mx[c] || {}).enqueue_utc).filter(Boolean).sort();
  const rows = sess.map((s) => {
    const mine = vs.filter((x) => owner[x.cid] === s), t = ts(s.cids);
    return { key: s.gid, s, mine, t, title: s.title || "(제목 없음)", id: (s.cli_session || [])[0] || (s.thread || [])[0] || s.gid };
  }).sort((a, b) => (a.t[0] || "").localeCompare(b.t[0] || ""));
  if (loose.length) rows.push({ key: "_loose", s: null, mine: loose, t: ts(loose.map((x) => x.cid)), title: "세션을 정하지 못한 입력", id: "" });
  for (const r of rows) {
    r.nIn = r.mine.filter((x) => x.source !== "system").length;
    r.nRemote = r.mine.filter((x) => x.source === "remote").length;
    r.devs = [...new Set(r.mine.filter((x) => x.source === "remote").map((x) => (x.attribution || {}).device).filter(Boolean))];
  }
  S.sessSel = S.sessSel || {};
  if (!rows.some((r) => r.key === S.sessSel[prod])) S.sessSel[prod] = (rows.find((r) => r.nRemote) || rows[0]).key;
  const box = h("div", null);
  const detail = h("div", { class: "sess-detail" });
  const cards = h("div", { class: "sess-cards", role: "tablist", "aria-label": "세션" });
  const day = (x) => (x ? fmtTs(x) : "");
  const drawDetail = () => {
    const r = rows.find((x) => x.key === S.sessSel[prod]);
    const meta = [];
    if (r.s) {
      meta.push(h("span", null, h("span", { class: "k" }, "세션 ID "), cut(r.id, "w-md")));
      if ((r.s.cse || []).length) meta.push(h("span", null, h("span", { class: "k" }, "원격 세션 "), r.s.cse.map((c) => cut("cse_" + c, "w-md"))));
      if (r.s.cwd) meta.push(h("span", null, h("span", { class: "k" }, "작업 폴더 "), h("span", { class: "mono" }, r.s.cwd)));
    }
    clear(detail).append(
      h("div", { class: "sess-dhead" }, h("h3", null, r.title), h("div", { class: "sess-dmeta small" }, meta),
        h("div", { class: "muted small" }, `${day(r.t[0])} ~ ${day(r.t[r.t.length - 1])} · 입력 ${r.nIn}건 중 원격 ${r.nRemote}건. 행을 누르면 상세 정보가 팝업으로 열립니다.`),
        r.s ? h("button", { type: "button", class: "btn small", style: "margin-top:6px", onclick: () => openChat(prod, r.id) }, "이 세션을 대화로 보기") : null),
      promptsTable(rc, prod, r.mine));
  };
  const drawCards = () => {
    clear(cards).append(...rows.map((r, i) => h("button", {
      type: "button", class: "sess-card" + (r.nRemote ? " has-remote" : "") + (r.key === "_loose" ? " loose" : ""), role: "tab",
      "aria-selected": S.sessSel[prod] === r.key ? "true" : "false",
      onclick: () => { S.sessSel[prod] = r.key; drawCards(); drawDetail(); },
    }, h("span", { class: "sess-no muted small" }, r.key === "_loose" ? "미정" : `세션 ${i + 1}`),
      h("span", { class: "sess-title" }, r.title),
      h("span", { class: "sess-time muted small mono" }, r.t.length ? `${day(r.t[0]).slice(0, 16)} ~ ${day(r.t[r.t.length - 1]).slice(11, 16)}` : "시각 없음"),
      h("span", { class: "sess-nums" },
        h("span", { class: "chip " + (r.nRemote ? "remote" : "local") }, r.nRemote ? `원격 ${r.nRemote}` : "원격 없음"),
        h("span", { class: "muted small" }, ` / 입력 ${r.nIn}`),
        r.devs.length ? h("span", null, " ", r.devs.map(devChip)) : null),
      h("span", { class: "sess-bar", "aria-hidden": "true" }, h("i", { style: `width:${r.nIn ? Math.round(100 * r.nRemote / r.nIn) : 0}%` })))));
  };
  box.append(h("p", { class: "muted small" }, `세션 ${sess.length}개` + (loose.length ? `와 세션을 정하지 못한 입력 ${loose.length}건` : "") + "이 있습니다. 세션 카드를 누르면 그 세션의 프롬프트가 아래에 나옵니다. 막대는 그 세션 입력 중 원격 입력의 비율입니다."),
    cards, detail);
  drawCards(); drawDetail();
  return box;
}
function promptsTable(rc, prod, subset) {
  const vs = rc.verdicts.verdicts, mx = Object.fromEntries((rc.matrix || []).map((m) => [m.cid, m]));
  const rmap = Object.fromEntries((rc.rules || []).map((r) => [r.id, r]));
  const appr = Object.fromEntries(((rc.crossdev || {}).approvals || []).map((a) => [a.label, a.device]));
  const rows = [];
  for (const x of subset || vs) {
    const m = mx[x.cid] || {};
    const exe = ((m.cells || []).find((c) => c.stage === "execution") || {});
    const idx = vs.indexOf(x);
    rows.push(h("tr", { class: "clickable", title: "누르면 상세 정보가 팝업으로 열립니다", onclick: () => promptDialog(rc, prod, idx) },
      h("td", null, tsEl(fmtTs(m.enqueue_utc)), h("div", { class: "muted small" }, x.label)), h("td", null, chipSrc(x.source)), h("td", { title: (x.agreement_rules || []).join(", ") }, chipAgree(x.agreement), (x.agreement_rules || []).length ? h("div", { class: "muted small" }, x.agreement_rules.join(", ")) : null),
      h("td", null, verdictDev(x)),
      h("td", null, chipSrc(x.host_source)),
      h("td", { class: "small rules" }, ruleChips(x.findings.filter((f) => f.status === "applied"), rmap), x.findings.some((f) => f.status === "applied") ? null : "-"),
      h("td", null, appr[x.label] ? appr[x.label].split(",").map(apprChip) : "-"),
      h("td", { class: "small" }, exe.value ? (STAGE_TXT[exe.value] || exe.value) + (exe.note ? ": " + exe.note : "") : "-"),
      h("td", { class: "small", title: m.content_head || "" }, (m.content_head || "").slice(0, 80))));
  }
  return h("div", { class: "tw" }, h("table", null, h("thead", null, h("tr", null, [h("span", null, "시각 ", tzButton(render)), "출처", term("확정 정도"), term("보낸 기기"), term("PC 단독 판정"), h("span", null, "근거 규칙 ", tip("후보 지표"), h("div", { class: "muted small legend" }, "단계: 직접 > 교차 > 정황 > 맥락")), "승인 기기", "실행 요약", "본문 앞부분"].map((t) => h("th", null, t)))), h("tbody", null, rows)));
}

// 근거 위치를 "파일 이름:위치"로 줄인다(전체 경로는 title 로 보인다)
function shortRef(r) {
  const m = /^(.*?)(:[^:\\/]+)?$/.exec(r) || [];
  const path = m[1] || r, loc = m[2] || "";
  return path.replace(/^[^:\\/]+:/, "").split(/[\\/]/).pop() + loc;
}
function refsLinks(prod, refs) { return h("span", { class: "refs" }, (refs || []).slice(0, 4).map((r) => h("button", { type: "button", class: "linkbtn", title: r, onclick: () => openRef(prod, r) }, r.length > 60 ? "…" + r.slice(-60) : r))); }
function simpleTable(head, rows) { return h("div", { class: "tw" }, h("table", null, h("thead", null, h("tr", null, head.map((t) => h("th", null, t)))), h("tbody", null, rows.map((r) => h("tr", null, r.map((c) => h("td", null, c))))))); }
function crossView(rc, prod) {
  const c = rc.crossdev, box = h("div", null);
  box.append(h("h3", null, "기기 쌍 키"), h("div", { class: "tw" }, h("table", null, h("thead", null, h("tr", null, ["종류", "값", "근거"].map((t) => h("th", null, t)))),
    h("tbody", null, (c.device_pair_keys || []).map((k) => h("tr", null, h("td", null, k.kind), h("td", null, cut(k.value, "w-md")), h("td", { class: "small" }, k.basis, refsLinks(prod, k.refs))))))));
  const at = c.attribution || {}, att = at.attributed || [], un = at.unattributed || [];
  box.append(h("h3", null, "보낸 기기 특정"), h("p", null, `원격 입력 ${at.remote_inputs ?? att.length + un.length}건 중 보낸 기기를 특정한 입력은 ${att.length}건, 특정하지 못한 입력은 ${un.length}건입니다.`),
    att.length ? simpleTable(["프롬프트", "기기", "근거 단위", "규칙"], att.map((a) => [a.label, devChip(a.device), UNIT_TXT[a.unit] || a.unit, (a.rules || []).join(", ")])) : h("p", { class: "muted" }, "기기를 특정한 입력이 없습니다."),
    un.length ? h("p", { class: "small" }, "기기 미확인: ", un.join(", ")) : null, h("p", { class: "muted small" }, at.note || ""));
  const hints = c.other_device_hints || [];
  box.append(h("h3", null, "다른 기기 입력 정황(추론)"), hints.length ? h("div", { class: "warn" }, "추론일 뿐이며, 입력을 보낸 기기를 특정한 것은 아닙니다.",
    h("ul", null, hints.map((x) => h("li", null, typeof x === "string" ? x : JSON.stringify(x))))) : h("p", { class: "muted" }, "없음"));
  const cg = c.connection_groups || [];
  box.append(h("h3", null, "연결 묶음(호스트에는 기기 이름이 없음)"), h("p", { class: "muted small" }, "Codex 호스트 기록에는 원격 입력이 연결 단위로만 남고 기기 이름은 남지 않습니다. 같은 연결로 들어온 입력을 한 묶음으로 보여 주며, 묶음이 곧 특정 기기를 뜻하지는 않습니다."),
    cg.length ? simpleTable(["연결", "입력"], cg.map((g) => [cut(g.connection, "w-md"), (g.inputs || []).join(", ")])) : h("p", { class: "muted" }, "없음"));
  box.append(h("h3", null, "승인 기기"), h("p", { class: "muted small" }, "W는 PC에서 승인, 원격은 원격에서 승인(기기는 알 수 없음), 미상은 승인 기록이 없는 경우(computer use 등)입니다."), h("div", { class: "tw" }, h("table", null, h("thead", null, h("tr", null, ["프롬프트", "기기", "값", "설명"].map((t) => h("th", null, t)))),
    h("tbody", null, (c.approvals || []).map((a) => h("tr", null, h("td", null, a.label), h("td", null, String(a.device).split(",").map(apprChip)), h("td", null, a.value), h("td", { class: "small" }, a.note)))))));
  box.append(h("h3", null, "휴대폰에서 연 세션"), h("p", { class: "muted small" }, "계정의 세션 목록에 있다는 뜻일 뿐, 이 휴대폰이 입력을 보냈다는 뜻은 아닙니다."), (c.mobile_viewed_sessions || []).length ? h("div", { class: "tw" }, h("table", null, h("tbody", null, c.mobile_viewed_sessions.map((s) => h("tr", null, h("td", null, s.kind), h("td", null, cut(s.id, "w-md")), h("td", null, s.on_host ? "PC에도 있음" : "PC에 없음"), h("td", null, refsLinks(prod, [s.ref]))))))) : h("p", { class: "muted" }, "없음"));
  const cons = c.consistency || {};
  const diff = cons.host_vs_cross_differs || [], ag = cons.agreement || {};
  box.append(h("h3", null, "판정 비교·확정 정도"));
  if (!diff.length) box.append(h("p", null, h("span", { class: "chip ok" }, "모순 없음"), " PC 단독 판정과 교차 판정이 같습니다."));
  else box.append(h("div", { class: "warn" }, "PC 단독 판정과 교차 판정이 다른 프롬프트: " + diff.map((d) => (typeof d === "string" ? d : JSON.stringify(d))).join(", ")));
  const cnt = {}; for (const k of Object.keys(ag)) (cnt[ag[k]] = cnt[ag[k]] || []).push(k);
  box.append(h("p", { class: "small" }, "확정 정도: ", Object.keys(cnt).map((k) => h("span", null, chipAgree(k) === "-" ? k : chipAgree(k), ` ${cnt[k].length}개`, k === "confirmed" ? "" : " (" + cnt[k].join(", ") + ")", "  "))));
  const ptc = phoneThreadsView(c.phone_threads, prod, true);
  if (ptc) box.append(ptc);
  if ((c.result_delivery || []).length) box.append(h("h3", null, "응답 수신"), h("pre", { class: "log" }, JSON.stringify(c.result_delivery, null, 1)));
  return box;
}
// 휴대폰에서 열어 본 원격 스레드(remote_threads.db). 지시·명령은 앞부분만, 화면 캡처는 개수만 보인다
function phoneThreadsView(list, prod, withHost) {
  if (!list || !list.length) return null;
  const box = h("div", null, h("h3", null, "휴대폰에서 열어 본 원격 스레드"),
    h("p", { class: "muted small" }, "휴대폰 앱이 원격 스레드를 열 때 마지막 몇 턴을 저장합니다. 지시와 명령은 이 휴대폰에서 '본' 내용이며, 이 휴대폰이 보냈다는 뜻은 아닙니다."));
  for (const t of list) {
    box.append(h("p", { class: "small" }, h("strong", null, t.title || "(제목 없음)"), " ", h("button", { type: "button", class: "btn small", onclick: () => openChat(prod, t.thread, null, "phone") }, "대화로 보기"),
      " · 스레드 ", cut(t.thread, "w-sm"), " · 호스트 ", cut(t.env || "-", "w-sm"),
      ` · 턴 ${t.turn_count}개` + (withHost && t.matched_host_turns != null ? `, 호스트 명령과 맞는 턴 ${t.matched_host_turns}개` : "")));
    const head = [`시작(${tzLabel()})`].concat(withHost ? ["호스트 명령"] : []).concat(["지시(앞부분)", "명령", "도구·화면", "응답(앞부분)", "근거"]);
    box.append(simpleTable(head, t.turns.map((r) => [tsEl(fmtTs(r.ts_utc))].concat(withHost ? [r.host_label || "-"] : []).concat([
      r.user_head || "-",
      r.command_count ? h("div", null, `${r.command_count}개`, (r.commands || []).slice(0, 3).map((c) => h("div", { class: "mono small" }, c))) : "-",
      [(r.tools || []).length ? `${r.tools.length}건` : "", r.screen_captures ? ` 화면 ${r.screen_captures}장` : ""].join("") || "-",
      r.assistant_head || "-", refsLinks(prod, [r.ref])]))));
  }
  return box;
}
function mobileView(m, prod) {
  const box = h("div", null);
  const ptv = phoneThreadsView(m.remote_threads, prod, false);
  if (ptv) box.append(ptv);
  box.append(h("h3", null, "제어한 PC"), (m.controlled_hosts || []).length ? h("div", { class: "tw" }, h("table", null, h("thead", null, h("tr", null, ["이름", "환경 ID", "작업 폴더", "등록 갱신", "마지막 연결", "근거"].map((t) => h("th", null, t)))),
    h("tbody", null, m.controlled_hosts.map((x) => h("tr", null, h("td", null, x.name), h("td", null, cut(x.env, "w-md")), h("td", null, cut(x.directory || "", "w-md")), h("td", null, tsEl(fmtTs(x.updated_at))), h("td", null, tsEl(fmtTs(x.last_connection_used_at))), h("td", null, refsLinks(prod, [x.ref]))))))) : h("p", { class: "muted" }, "없음"));
  box.append(h("h3", null, "세션 목록"), (m.sessions || []).length ? h("div", { class: "tw" }, h("table", null, h("tbody", null, m.sessions.map((s) => h("tr", null, h("td", null, cut(s.id, "w-md")), h("td", null, (s.versions || []).length + "개 판"), h("td", null, refsLinks(prod, (s.versions || []).map((x) => x.ref)))))))) : h("p", { class: "muted" }, "없음"));
  const aw = m.activity_windows || [];
  box.append(h("h3", null, "원격 활동 구간"), aw.length ? h("div", { class: "tw" }, h("table", null, h("thead", null, h("tr", null, ["종류", `시작(${tzLabel()})`, "끝", "근거"].map((t) => h("th", null, t)))),
    h("tbody", null, aw.map((x) => h("tr", null, h("td", null, x.kind === "remote_session_service" ? "원격 세션 서비스" : x.kind === "app_foreground" ? "앱 전면" : x.kind), h("td", null, tsEl(fmtTs(x.start))), h("td", null, tsEl(fmtTs(x.end))), h("td", null, refsLinks(prod, [x.ref]))))))) : h("p", { class: "muted" }, "없음"));
  const hl = m.host_last_connections || [];
  box.append(h("h3", null, "호스트별 마지막 연결"), hl.length ? simpleTable(["호스트 키", "환경 ID", `시각(${tzLabel()})`, "근거"], hl.map((x) => [cut(x.host_key, "w-md"), x.env ? cut(x.env, "w-md") : "-", tsEl(fmtTs(x.ts_utc)), refsLinks(prod, [x.ref])])) : h("p", { class: "muted" }, "없음"));
  const SK = { send_succeeded: "전송 성공", ttft: "첫 응답까지 시간(ttft)", first_text: "첫 응답 글", message_sent: "메시지 전송" };
  const sr = m.send_records || [];
  box.append(h("h3", null, "휴대폰 전송 기록"), sr.length ? simpleTable([`시각(${tzLabel()})`, "종류", "UUID", "근거"], sr.slice(0, 300).map((x) => [tsEl(fmtTs(x.ts_utc)), SK[x.kind] || x.kind, x.uuid ? cut(x.uuid, "w-md") : "-", refsLinks(prod, [x.ref])])) : h("p", { class: "muted" }, "없음"));
  const al = m.account_session_list || [];
  box.append(h("h3", null, "계정 단위 세션 목록"), h("p", { class: "muted small" }, "계정에 속한 세션 목록입니다. 이 휴대폰이 그 세션을 썼다는 뜻은 아닙니다."),
    al.length ? h("pre", { class: "log" }, JSON.stringify(al.slice(0, 200), null, 1)) : h("p", { class: "muted" }, "없음"));
  box.append(h("h3", null, "알 수 없는 것"), h("ul", null, (m.not_knowable || []).map((x) => h("li", null, x))));
  return box;
}
function comboView(cc) {
  const combos = cc.combos || ["H", "H+M"];
  const nm = { H: "PC만(H)", "H+M": "PC+휴대폰 FFS(H+M)" };
  return h("div", null, h("p", { class: "small" }, `PC 단독 판정과 전체 조합 판정이 같은 프롬프트: ${cc.agree_H_vs_full}/${cc.commands}`),
    h("div", { class: "tw" }, h("table", null, h("thead", null, h("tr", null, [h("th", null, "수준"), ...combos.map((c) => h("th", null, nm[c] || c))])),
      h("tbody", null, Object.keys(cc.levels[combos[0]] || {}).map((l) => h("tr", null, h("td", null, "수준 " + l), ...combos.map((c) => h("td", null, ST_KO[cc.levels[c][l]] || cc.levels[c][l]))))))),
    reveal("프롬프트별 비교", false, h("div", { class: "tw" }, h("table", null, h("thead", null, h("tr", null, [h("th", null, "프롬프트"), ...combos.map((c) => h("th", null, nm[c] || c)), h("th", null, "전체와 같음")])),
      h("tbody", null, cc.rows.map((r) => h("tr", null, h("td", null, r.label), ...combos.map((c) => h("td", null, r[c] ? [chipSrc(r[c].source), " ", r[c].device === "W" ? "W " : r[c].source === "remote" ? (r[c].device === "A" ? "A " : "기기 미확인 ") : "", r[c].level || ""] : "-")), h("td", null, r.same_as_full ? "예" : h("span", { class: "chip conflict" }, "아니오")))))))));
}
async function loadEvents(prod) {
  const box = $("#evbox");
  if (!box) return;
  const f = S.evFilter;
  const q = new URLSearchParams({ device: f.device, event: f.event, q: f.q, from: f.from, to: f.to, offset: f.offset, limit: 200 });
  const d = await guard(() => api(`/api/case/${S.caseId}/events/${prod}?${q}`));
  if (!d) return;
  const reload = () => { f.offset = 0; loadEvents(prod); };
  clear(box).append(
    h("div", { class: "filters" },
      h("select", { class: "sel", "aria-label": "기기", style: "flex:none;width:auto", onchange: (e) => { f.device = e.target.value; reload(); } }, h("option", { value: "" }, "두 기기 모두"), h("option", { value: "W", selected: f.device === "W" }, "데스크톱"), h("option", { value: "A", selected: f.device === "A" }, "휴대폰")),
      h("select", { class: "sel", "aria-label": "사건 종류", style: "flex:none;width:auto", onchange: (e) => { f.event = e.target.value; reload(); } }, h("option", { value: "" }, "모든 사건"),
        Object.entries(d.event_types).sort((a, b) => b[1] - a[1]).map(([k, n]) => h("option", { value: k, selected: f.event === k }, `${k} (${n})`))),
      h("input", { type: "text", class: "txt", placeholder: "검색", value: f.q, "aria-label": "검색", style: "flex:1 1 160px", onchange: (e) => { f.q = e.target.value; reload(); } }),
      h("input", { type: "text", class: "txt", placeholder: "시작(UTC, 예 2026-11-12T10:00)", value: f.from, style: "flex:1 1 150px", "aria-label": "시작", onchange: (e) => { f.from = e.target.value; reload(); } }),
      h("input", { type: "text", class: "txt", placeholder: "끝(UTC)", value: f.to, style: "flex:1 1 150px", "aria-label": "끝", onchange: (e) => { f.to = e.target.value; reload(); } }),
      tzButton(() => loadEvents(prod))),
    h("div", { class: "small muted" }, `${d.total}건 중 ${d.offset + 1}-${d.offset + d.events.length} `,
      h("button", { class: "btn", type: "button", disabled: f.offset <= 0, onclick: () => { f.offset = Math.max(0, f.offset - 200); loadEvents(prod); } }, "이전"), " ",
      h("button", { class: "btn", type: "button", disabled: d.offset + d.events.length >= d.total, onclick: () => { f.offset += 200; loadEvents(prod); } }, "다음")),
    h("div", { class: "tw" }, h("table", null, h("thead", null, h("tr", null, [`시각(${tzLabel()})`, "기기", "사건", "종류", "근거"].map((t) => h("th", null, t)))),
      h("tbody", null, d.events.map((e) => h("tr", { class: "clickable", onclick: () => openRef(prod, e.source_ref.path + ":" + e.source_ref.loc) },
        h("td", null, tsEl(fmtTs(e.ts_utc))), h("td", null, devChip(e.device)), h("td", null, e.event), h("td", null, e.source_type), h("td", null, cut(e.source_ref.path + " " + e.source_ref.loc, "w-lg"))))))));
}

// ------------------------------------------------------------------ ⑤ 보고서
async function download(path, name, open) {
  const r = await guard(() => api(path));
  if (!r) return;
  const blob = await r.blob();
  const url = URL.createObjectURL(blob);
  if (open) { window.open(url, "_blank"); return; }
  const a = h("a", { href: url, download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
async function viewReport(v) {
  const list = prodsAnalyzed("has_rc").filter((p) => selAgents().includes(p));
  const ind = S.indicators || (S.indicators = await api("/api/indicators"));
  v.append(list.length ? concl(`보고서 ${prodsAnalyzed("has_report").length}건을 내려받을 수 있습니다.`, "보고서는 인쇄용 HTML이고, 판정표는 CSV로 내려받습니다.", null)
    : concl("아직 보고서가 없습니다. 원격제어 분석을 먼저 실행하세요.", null, null));
  if (!list.length) v.append(empty("분석 결과 없음", "④에서 분석을 실행하면 에이전트별 보고서가 만들어집니다.", h("button", { class: "btn", type: "button", onclick: () => goStage(4) }, "④로 이동")));
  v.append(h("div", { class: "cols" }, list.map((p) => h("div", { class: "card prod-card " + p }, pname(p, true), " ", S.c.analysis[p].mode ? MODE_TXT[S.c.analysis[p].mode][0] : "",
    h("div", { style: "margin-top:6px;display:flex;gap:6px;flex-wrap:wrap" },
      h("button", { class: "btn primary", type: "button", onclick: () => download(`/api/case/${S.caseId}/report/${p}`, `rcrecon_${S.caseId}_${p}_report.html`) }, "보고서 내려받기"),
      h("button", { class: "btn", type: "button", onclick: () => download(`/api/case/${S.caseId}/report/${p}`, "", true) }, "새 탭에서 열기"),
      h("button", { class: "btn", type: "button", onclick: () => download(`/api/case/${S.caseId}/export/${p}.csv`, `rcrecon_${S.caseId}_${p}_verdicts.csv`) }, "판정표 CSV"))))));
  v.append(h("h2", null, "지표 사전"), h("p", { class: "muted" }, "정의 파일에 있는 원격 지표와 판정 규칙입니다. ", tip("후보 지표"), "는 의미를 아직 검증하지 못한 지표입니다."));
  const stat = (x) => x.candidate ? h("span", { class: "chip cand" }, "후보") : x.verified === true ? h("span", { class: "chip ok" }, "확인") : h("span", { class: "chip no" }, "미기재");
  v.append(h("h3", null, `원격 지표 ${ind.indicators.length}건`), h("div", { class: "tw" }, h("table", null, h("thead", null, h("tr", null, ["ID", "에이전트", "의미", "근거 문서", "확인 상태"].map((t) => h("th", null, t)))),
    h("tbody", null, ind.indicators.map((x) => h("tr", null, h("td", null, cut(x.id, "w-md")), h("td", null, x.product), h("td", { class: "small" }, x.meaning), h("td", { class: "small" }, [].concat(x.basis || []).join(" ")), h("td", null, stat(x))))))));
  v.append(h("h3", null, `판정 규칙 ${ind.rules.length}건`), h("div", { class: "tw" }, h("table", null, h("thead", null, h("tr", null, ["ID", "규칙 집합", "근거 수준", "의미", "근거 문서", "확인 상태"].map((t) => h("th", null, t)))),
    h("tbody", null, ind.rules.map((x) => h("tr", null, h("td", null, mono(x.id)), h("td", null, x.ruleset + " " + (x.version || "")), h("td", null, { direct: "직접 근거", cross_device: "교차기기 근거", circumstantial: "정황", context: "맥락" }[x.level] || x.level || ""),
      h("td", { class: "small" }, x.meaning), h("td", { class: "small" }, x.basis || ""), h("td", null, stat(x))))))));
}

// ------------------------------------------------------------------ 시작
// 상단 막대 높이를 CSS 변수로 둔다. ③ 작업 영역이 창 높이에서 이 값을 빼고 꼭 맞게 채운다
function trackTopHeight() {
  const top = $("#top");
  const set = () => document.documentElement.style.setProperty("--top-h", top.offsetHeight + "px");
  set();
  if (window.ResizeObserver) new ResizeObserver(set).observe(top); else window.addEventListener("resize", set);
}
async function start() {
  trackTopHeight();
  const startHash = location.hash.replace(/^#/, "");
  const m = /token=([^&]+)/.exec(location.hash);
  if (m) { S.token = decodeURIComponent(m[1]); try { sessionStorage.setItem("rcrecon-token", S.token); } catch (e) { /* 저장소가 막힌 경우 무시 */ } history.replaceState(null, "", location.pathname); }
  else { try { S.token = sessionStorage.getItem("rcrecon-token") || ""; } catch (e) { S.token = ""; } }
  if (!S.token) { renderTop(); $("#view").append(h("div", { class: "warn" }, "토큰이 없습니다. 서버가 출력한 주소(#token=… 포함)로 다시 여세요.")); return; }
  await guard(loadCases);
  const hp = new URLSearchParams(startHash);
  if (hp.get("tz")) S.tz = hp.get("tz");
  if (hp.get("prod")) S.prodSel = { 3: hp.get("prod"), 4: hp.get("prod") };
  if (hp.get("case")) { await selectCase(hp.get("case")); if (hp.get("ref")) { await openRef(hp.get("prod") || "codex", hp.get("ref")); return; } if (hp.get("stage")) { S.stage = Number(hp.get("stage")); render(); } return; }
  render();
}
start();
