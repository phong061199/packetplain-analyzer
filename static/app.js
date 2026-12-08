/**
 * PacketPlain — Bilingual (English default / Vietnamese toggle)
 * Plain-language network & Wi-Fi / VLAN packet explainer.
 */

const UI_TEXT = {
  en: {
    pageTitle: "PacketPlain — Understand Your Wi-Fi & VLAN in Plain English",
    brandSub: "Plain-English network & Wi-Fi VLAN explainer",
    monitorBtn: "Monitor Wi-Fi / VLAN",
    stopBtn: "Stop Monitoring",
    scopeVlan: "Whole Wi-Fi / VLAN",
    scopeSelf: "My Device Only",
    scopeVlanTip: "Promiscuous mode: captures all visible Wi-Fi / VLAN traffic (broadcasts, ARP, mDNS, DHCP, and mirrored packets from other devices).",
    scopeSelfTip: "Captures traffic to and from this computer only.",
    devicesBtn: (n) => `VLAN Devices (${n})`,
    examplesBtn: "Examples",
    openFile: "Open PCAP",
    langBadge: "EN",
    langSwitch: "Switch to Vietnamese",
    statusLiveVlan: "Monitoring whole Wi-Fi / VLAN live...",
    statusLiveSelf: "Monitoring this device live...",
    statusStopped: "Monitoring stopped",
    statusExample: (name) => `Viewing example: ${name}`,
    statusFile: (name) => `Viewing file: ${name}`,
    pillAll: "All",
    pillOther: (n) => `Other VLAN Devices (${n})`,
    pillWeb: "Web Browsing",
    pillDns: "Site Lookups",
    pillLan: "Local Wi-Fi",
    pillWarn: "Warnings",
    searchPlaceholder: "Search: website, iPhone, warning...",
    modeSteps: "Step by Step",
    modeStories: "By Conversation",
    clearBtn: "Clear",
    emptyTitle: "Pick any item on the left to see what it means",
    emptySub: "PacketPlain translates raw network packets into everyday language with real-world analogies.",
    capFrom: "Sender",
    capTo: "Receiver",
    headWhat: "What just happened?",
    headAnalogy: "Real-world analogy",
    headNext: "What happens next?",
    techTitle: "Deep Dive (For learners / Wireshark comparison)",
    techHint: "Click to expand",
    wsCap: "Original Wireshark summary:",
    flowBadge: "Complete Story",
    flowSteps: (n) => `${n} steps`,
    flowIntro: "Here is everything that happened in order from start to finish:",
    modalTitle: "Choose an Example Scenario",
    modalSub: "Explore common network & Wi-Fi VLAN situations in plain language",
    devicesTitle: "Devices Seen on This Wi-Fi / VLAN",
    devicesSub: "Promiscuous mode sees ARP, DHCP, mDNS, SSDP, broadcasts, and any mirrored/open traffic from nearby devices on the same VLAN.",
    noMatch: "No network activity matches this filter.",
    waitingLive: "Listening live on Wi-Fi / VLAN — real packets will appear here automatically...",
    noDevices: "No LAN/VLAN devices detected yet. Start monitoring or load an example.",
    selfTag: "My Device",
    routerTag: "Wi-Fi Router",
    otherTag: "Same Wi-Fi / VLAN",
    stepTag: (n) => `${n} steps`,
    exampleTag: (n) => `${n} illustrated steps`,
    bytesUnit: "bytes",
    pktUnit: (n) => `${n} pkt`,
    noAdapter: "No live adapter",
    captureFailed: "Capture failed.",
    openFileFailed: "Could not open file.",
    connectFailed: "Could not connect to PacketPlain server.",
    toastStartedVlan: "Listening to all visible Wi-Fi / VLAN traffic...",
    toastStartedSelf: "Listening to this device's traffic...",
    toastNoIface: "No network adapter selected.",
    toastLangSwitched: "Switched to English",
  },
  vi: {
    pageTitle: "PacketPlain — Giải thích mạng Wi-Fi & VLAN bằng tiếng Việt",
    brandSub: "Giải thích mạng & toàn bộ Wi-Fi cùng VLAN bằng tiếng Việt dễ hiểu",
    monitorBtn: "Theo dõi Wi-Fi / VLAN",
    stopBtn: "Dừng theo dõi",
    scopeVlan: "Toàn bộ Wi-Fi / VLAN",
    scopeSelf: "Chỉ máy của tôi",
    scopeVlanTip: "Chế độ Promiscuous: nghe tất cả lưu lượng thấy được trên Wi-Fi / VLAN (ARP, DHCP, mDNS, SSDP, broadcast và gói phản chiếu từ thiết bị khác).",
    scopeSelfTip: "Chỉ bắt các gói tin gửi đến hoặc đi từ máy tính này.",
    devicesBtn: (n) => `Thiết bị VLAN (${n})`,
    examplesBtn: "Ví dụ mẫu",
    openFile: "Mở file PCAP",
    langBadge: "VI",
    langSwitch: "Đổi sang Tiếng Anh",
    statusLiveVlan: "Đang theo dõi toàn bộ Wi-Fi / VLAN trực tiếp...",
    statusLiveSelf: "Đang theo dõi riêng máy của bạn...",
    statusStopped: "Đã dừng theo dõi mạng",
    statusExample: (name) => `Đang xem ví dụ: ${name}`,
    statusFile: (name) => `Đang xem file: ${name}`,
    pillAll: "Tất cả",
    pillOther: (n) => `Thiết bị khác (${n})`,
    pillWeb: "Lướt Web",
    pillDns: "Tìm địa chỉ web",
    pillLan: "Mạng trong nhà",
    pillWarn: "Cảnh báo",
    searchPlaceholder: "Tìm nhanh: tên web, iPhone, cảnh báo...",
    modeSteps: "Từng hoạt động",
    modeStories: "Gom theo cuộc hội thoại",
    clearBtn: "Làm mới",
    emptyTitle: "Chọn một dòng bên trái để xem máy tính đang làm gì",
    emptySub: "PacketPlain dịch các gói tin kỹ thuật sang ngôn ngữ đời thường kèm ví dụ minh họa.",
    capFrom: "Bên gửi",
    capTo: "Bên nhận",
    headWhat: "Chuyện gì vừa xảy ra?",
    headAnalogy: "Ví dụ dễ hiểu ngoài đời",
    headNext: "Bước tiếp theo sẽ là gì?",
    techTitle: "Tìm hiểu sâu (Dành cho người học mạng / so sánh Wireshark)",
    techHint: "Bấm để mở rộng",
    wsCap: "Dòng gốc trong Wireshark:",
    flowBadge: "Câu chuyện trọn vẹn",
    flowSteps: (n) => `${n} bước`,
    flowIntro: "Toàn bộ các bước đã diễn ra theo đúng thứ tự từ đầu đến cuối:",
    modalTitle: "Chọn một tình huống mẫu để xem thử",
    modalSub: "Khám phá hoạt động mạng và các thiết bị trên cùng Wi-Fi / VLAN",
    devicesTitle: "Các thiết bị thấy trên cùng Wi-Fi / VLAN",
    devicesSub: "Chế độ Promiscuous ghi nhận ARP, DHCP, mDNS, SSDP, broadcast và lưu lượng phản chiếu từ các thiết bị khác cùng VLAN.",
    noMatch: "Không có hoạt động nào khớp bộ lọc hiện tại.",
    waitingLive: "Đang lắng nghe trực tiếp trên Wi-Fi / VLAN — gói tin thật sẽ hiện ra ngay...",
    noDevices: "Chưa phát hiện thiết bị nội bộ nào. Hãy bật theo dõi hoặc mở ví dụ mẫu.",
    selfTag: "Máy của bạn",
    routerTag: "Router Wi-Fi",
    otherTag: "Cùng Wi-Fi / VLAN",
    stepTag: (n) => `${n} bước`,
    exampleTag: (n) => `${n} hoạt động minh họa`,
    bytesUnit: "byte",
    pktUnit: (n) => `${n} gói`,
    noAdapter: "Không có card mạng",
    captureFailed: "Không thể bắt đầu theo dõi mạng.",
    openFileFailed: "Không đọc được file này.",
    connectFailed: "Không thể kết nối tới máy chủ PacketPlain.",
    toastStartedVlan: "Đang lắng nghe toàn bộ Wi-Fi / VLAN...",
    toastStartedSelf: "Đang theo dõi riêng máy của bạn...",
    toastNoIface: "Chưa chọn card mạng.",
    toastLangSwitched: "Đã chuyển sang Tiếng Việt",
  },
};

const state = {
  lang: "en",
  promiscuous: true,
  packets: [],
  devices: [],
  filtered: [],
  selectedId: null,
  selectedFlowId: null,
  viewMode: "steps",
  category: "all",
  query: "",
  capturing: false,
  scenarios: [],
  sourceMode: "example", // "example" | "file" | "live" | "stopped"
  sourceLabel: "",
};

const els = {
  brandSub: document.getElementById("brandSub"),
  ifaceSelect: document.getElementById("ifaceSelect"),
  btnCaptureToggle: document.getElementById("btnCaptureToggle"),
  btnScopeToggle: document.getElementById("btnScopeToggle"),
  scopeLabel: document.getElementById("scopeLabel"),
  btnDevicesModal: document.getElementById("btnDevicesModal"),
  devicesBtnLabel: document.getElementById("devicesBtnLabel"),
  btnScenarioModal: document.getElementById("btnScenarioModal"),
  examplesBtnLabel: document.getElementById("examplesBtnLabel"),
  openFileLabel: document.getElementById("openFileLabel"),
  btnLangToggle: document.getElementById("btnLangToggle"),
  langBadge: document.getElementById("langBadge"),
  langSwitchText: document.getElementById("langSwitchText"),
  btnCloseModal: document.getElementById("btnCloseModal"),
  scenarioModal: document.getElementById("scenarioModal"),
  scenarioGrid: document.getElementById("scenarioGrid"),
  devicesModal: document.getElementById("devicesModal"),
  btnCloseDevices: document.getElementById("btnCloseDevices"),
  devicesGrid: document.getElementById("devicesGrid"),
  devicesModalTitle: document.getElementById("devicesModalTitle"),
  devicesModalSub: document.getElementById("devicesModalSub"),
  modalTitle: document.getElementById("modalTitle"),
  modalSub: document.getElementById("modalSub"),
  pcapUpload: document.getElementById("pcapUpload"),
  searchInput: document.getElementById("searchInput"),
  pills: Array.from(document.querySelectorAll(".pill")),
  pillAllText: document.getElementById("pillAllText"),
  pillOtherVlan: document.getElementById("pillOtherVlan"),
  pillWeb: document.getElementById("pillWeb"),
  pillDns: document.getElementById("pillDns"),
  pillLan: document.getElementById("pillLan"),
  pillWarnText: document.getElementById("pillWarnText"),
  modeSteps: document.getElementById("modeSteps"),
  modeStories: document.getElementById("modeStories"),
  btnClear: document.getElementById("btnClear"),
  feedList: document.getElementById("feedList"),
  detailEmpty: document.getElementById("detailEmpty"),
  emptyTitle: document.getElementById("emptyTitle"),
  emptySub: document.getElementById("emptySub"),
  packetDetail: document.getElementById("packetDetail"),
  flowDetail: document.getElementById("flowDetail"),
  detailTag: document.getElementById("detailTag"),
  detailSec: document.getElementById("detailSec"),
  detailTitle: document.getElementById("detailTitle"),
  capFrom: document.getElementById("capFrom"),
  capTo: document.getElementById("capTo"),
  fromIcon: document.getElementById("fromIcon"),
  toIcon: document.getElementById("toIcon"),
  detailFrom: document.getElementById("detailFrom"),
  detailTo: document.getElementById("detailTo"),
  detailSpeed: document.getElementById("detailSpeed"),
  headWhat: document.getElementById("headWhat"),
  headAnalogy: document.getElementById("headAnalogy"),
  headNext: document.getElementById("headNext"),
  detailWhat: document.getElementById("detailWhat"),
  detailAnalogy: document.getElementById("detailAnalogy"),
  detailNext: document.getElementById("detailNext"),
  techSummaryTitle: document.getElementById("techSummaryTitle"),
  techSummaryHint: document.getElementById("techSummaryHint"),
  wsCap: document.getElementById("wsCap"),
  detailWiresharkRaw: document.getElementById("detailWiresharkRaw"),
  layersContainer: document.getElementById("layersContainer"),
  flowBadgeText: document.getElementById("flowBadgeText"),
  flowStepCount: document.getElementById("flowStepCount"),
  flowTitle: document.getElementById("flowTitle"),
  flowIntro: document.getElementById("flowIntro"),
  flowSteps: document.getElementById("flowSteps"),
  liveDot: document.getElementById("liveDot"),
  captureStateText: document.getElementById("captureStateText"),
  countAll: document.getElementById("countAll"),
  countWarn: document.getElementById("countWarn"),
  toast: document.getElementById("toast"),
};

function t() {
  return UI_TEXT[state.lang] || UI_TEXT.en;
}

function escapeHtml(text) {
  return String(text ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function getCategoryIcon(category) {
  switch (category) {
    case "dns":
      return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>`;
    case "web_secure":
      return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`;
    case "handshake":
      return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>`;
    case "lan":
      return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/></svg>`;
    case "warning":
    case "web_plain":
      return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`;
    default:
      return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>`;
  }
}

function getActorIcon(name) {
  if (name.includes("My Device") || name.includes("Máy của bạn") || name.includes("This Computer")) {
    return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="2" y1="21" x2="22" y2="21"/></svg>`;
  }
  if (name.includes("Router") || name.includes("VLAN") || name.includes("LAN") || name.includes("Wi-Fi") || name.includes("Nearby Device")) {
    return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="14" width="20" height="7" rx="2"/><path d="M6 14V9a6 6 0 0 1 12 0v5"/></svg>`;
  }
  return `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>`;
}

let toastTimer = null;
function showToast(msg) {
  els.toast.textContent = msg;
  els.toast.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => els.toast.classList.add("hidden"), 3200);
}

function matchesCategory(pkt, cat) {
  if (cat === "all") return true;
  if (cat === "other_vlan") return Boolean(pkt.involves_other_vlan);
  if (cat === "web") return ["web_secure", "web_plain", "handshake"].includes(pkt.category);
  if (cat === "dns") return pkt.category === "dns";
  if (cat === "lan") return pkt.category === "lan";
  if (cat === "warning") return ["warning", "web_plain"].includes(pkt.category);
  return true;
}

function getFilteredPackets() {
  const q = state.query.trim().toLowerCase();
  return state.packets.filter((pkt) => {
    if (!matchesCategory(pkt, state.category)) return false;
    if (!q) return true;
    const hay = [
      pkt.protocol_badge,
      pkt.headline,
      pkt.plain_summary,
      pkt.who_from,
      pkt.who_to,
      pkt.flow_label,
      pkt.story?.what_happened,
    ]
      .join(" ")
      .toLowerCase();
    return hay.includes(q);
  });
}

function buildFlows(packets) {
  const map = new Map();
  for (const pkt of packets) {
    if (!map.has(pkt.flow_id)) {
      map.set(pkt.flow_id, {
        id: pkt.flow_id,
        label: pkt.flow_label,
        color: pkt.color,
        category: pkt.category,
        packets: [],
      });
    }
    map.get(pkt.flow_id).packets.push(pkt);
  }
  return Array.from(map.values());
}

function applyStaticUIText() {
  const tr = t();
  document.documentElement.lang = state.lang;
  document.title = tr.pageTitle;
  els.brandSub.textContent = tr.brandSub;
  els.examplesBtnLabel.textContent = tr.examplesBtn;
  els.openFileLabel.textContent = tr.openFile;
  els.langBadge.textContent = tr.langBadge;
  els.langSwitchText.textContent = tr.langSwitch;

  els.scopeLabel.textContent = state.promiscuous ? tr.scopeVlan : tr.scopeSelf;
  els.btnScopeToggle.title = state.promiscuous ? tr.scopeVlanTip : tr.scopeSelfTip;
  els.btnScopeToggle.classList.toggle("active", state.promiscuous);

  els.devicesBtnLabel.textContent = tr.devicesBtn(state.devices.length);
  els.pillAllText.textContent = tr.pillAll;
  const otherCount = state.packets.filter((p) => p.involves_other_vlan).length;
  els.pillOtherVlan.textContent = tr.pillOther(otherCount);
  els.pillWeb.textContent = tr.pillWeb;
  els.pillDns.textContent = tr.pillDns;
  els.pillLan.textContent = tr.pillLan;
  els.pillWarnText.textContent = tr.pillWarn;

  els.searchInput.placeholder = tr.searchPlaceholder;
  els.modeSteps.textContent = tr.modeSteps;
  els.modeStories.textContent = tr.modeStories;
  els.btnClear.textContent = tr.clearBtn;

  els.emptyTitle.textContent = tr.emptyTitle;
  els.emptySub.textContent = tr.emptySub;
  els.capFrom.textContent = tr.capFrom;
  els.capTo.textContent = tr.capTo;
  els.headWhat.textContent = tr.headWhat;
  els.headAnalogy.textContent = tr.headAnalogy;
  els.headNext.textContent = tr.headNext;
  els.techSummaryTitle.textContent = tr.techTitle;
  els.techSummaryHint.textContent = tr.techHint;
  els.wsCap.textContent = tr.wsCap;
  els.flowBadgeText.textContent = tr.flowBadge;
  els.flowIntro.textContent = tr.flowIntro;
  els.modalTitle.textContent = tr.modalTitle;
  els.modalSub.textContent = tr.modalSub;
  els.devicesModalTitle.textContent = tr.devicesTitle;
  els.devicesModalSub.textContent = tr.devicesSub;
}

function updateCountsAndStatus() {
  const tr = t();
  applyStaticUIText();
  els.countAll.textContent = String(state.packets.length);
  const warnCount = state.packets.filter((p) => p.category === "warning" || p.category === "web_plain").length;
  els.countWarn.textContent = String(warnCount);

  if (state.capturing) {
    els.liveDot.classList.add("live");
    els.captureStateText.textContent = state.promiscuous ? tr.statusLiveVlan : tr.statusLiveSelf;
    els.btnCaptureToggle.classList.add("capturing");
    els.btnCaptureToggle.innerHTML = `
      <svg class="icon" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><rect x="6" y="6" width="12" height="12" rx="2"/></svg>
      <span>${escapeHtml(tr.stopBtn)}</span>
    `;
  } else {
    els.liveDot.classList.remove("live");
    els.btnCaptureToggle.classList.remove("capturing");
    els.btnCaptureToggle.innerHTML = `
      <svg class="icon" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><polygon points="6 4 20 12 6 20 6 4"/></svg>
      <span>${escapeHtml(tr.monitorBtn)}</span>
    `;
    if (state.sourceMode === "example") {
      const activeSc = state.scenarios.find((s) => s.id === state.sourceLabel) || state.scenarios[0];
      els.captureStateText.textContent = tr.statusExample(activeSc ? activeSc.title : "Wi-Fi / VLAN");
    } else if (state.sourceMode === "file") {
      els.captureStateText.textContent = tr.statusFile(state.sourceLabel);
    } else if (state.sourceMode === "stopped") {
      els.captureStateText.textContent = tr.statusStopped;
    }
  }
}

function renderSidebar() {
  const tr = t();
  state.filtered = getFilteredPackets();

  if (state.viewMode === "stories") {
    const flows = buildFlows(state.filtered);
    if (flows.length === 0) {
      els.feedList.innerHTML = `<div class="empty-card"><p>${escapeHtml(tr.noMatch)}</p></div>`;
      return;
    }
    if (!state.selectedFlowId || !flows.some((f) => f.id === state.selectedFlowId)) {
      state.selectedFlowId = flows[0].id;
    }
    els.feedList.innerHTML = flows
      .map((f) => {
        const sel = f.id === state.selectedFlowId ? "selected" : "";
        const lastPkt = f.packets[f.packets.length - 1];
        return `
          <button class="feed-item ${sel}" data-flow-id="${escapeHtml(f.id)}" type="button">
            <div class="feed-ico" style="background: ${escapeHtml(f.color)}22; color: ${escapeHtml(f.color)}">
              ${getCategoryIcon(f.category)}
            </div>
            <div class="feed-body">
              <div class="feed-kicker" style="color: ${escapeHtml(f.color)}">${escapeHtml(tr.stepTag(f.packets.length))}</div>
              <div class="feed-title">${escapeHtml(f.label)}</div>
              <div class="feed-route">${escapeHtml(lastPkt.who_from)} ↔ ${escapeHtml(lastPkt.who_to)}</div>
            </div>
          </button>
        `;
      })
      .join("");
    return;
  }

  if (state.filtered.length === 0) {
    const emptyMsg = state.capturing && state.packets.length === 0 ? tr.waitingLive : tr.noMatch;
    els.feedList.innerHTML = `<div class="empty-card"><p>${escapeHtml(emptyMsg)}</p></div>`;
    return;
  }

  els.feedList.innerHTML = state.filtered
    .map((pkt) => {
      const sel = pkt.id === state.selectedId ? "selected" : "";
      const vlanNote = pkt.vlan_id ? ` · VLAN ${pkt.vlan_id}` : "";
      return `
        <button class="feed-item ${sel}" data-id="${pkt.id}" type="button">
          <div class="feed-ico" style="background: ${escapeHtml(pkt.color)}22; color: ${escapeHtml(pkt.color)}">
            ${getCategoryIcon(pkt.category)}
          </div>
          <div class="feed-body">
            <div class="feed-kicker" style="color: ${escapeHtml(pkt.color)}">${escapeHtml(pkt.protocol_badge)}${escapeHtml(vlanNote)}</div>
            <div class="feed-title">${escapeHtml(pkt.headline)}</div>
            <div class="feed-route">${escapeHtml(pkt.who_from)} → ${escapeHtml(pkt.who_to)}</div>
          </div>
        </button>
      `;
    })
    .join("");
}

function renderDetail() {
  const tr = t();
  if (state.viewMode === "stories") {
    const flows = buildFlows(state.filtered);
    const flow = flows.find((f) => f.id === state.selectedFlowId) || flows[0];
    if (!flow) {
      els.detailEmpty.classList.remove("hidden");
      els.packetDetail.classList.add("hidden");
      els.flowDetail.classList.add("hidden");
      return;
    }
    els.detailEmpty.classList.add("hidden");
    els.packetDetail.classList.add("hidden");
    els.flowDetail.classList.remove("hidden");

    els.flowTitle.textContent = flow.label;
    els.flowStepCount.textContent = tr.flowSteps(flow.packets.length);
    els.flowSteps.innerHTML = flow.packets
      .map((pkt, idx) => `
        <div class="timeline-row">
          <div class="step-badge">${idx + 1}</div>
          <div class="step-box" style="border-left: 4px solid ${escapeHtml(pkt.color)}">
            <h4>${escapeHtml(pkt.headline)}</h4>
            <p>${escapeHtml(pkt.plain_summary)}</p>
            <div class="step-meta">${escapeHtml(pkt.who_from)} → ${escapeHtml(pkt.who_to)}</div>
          </div>
        </div>
      `)
      .join("");
    return;
  }

  const pkt = state.packets.find((p) => p.id === state.selectedId);
  if (!pkt) {
    els.detailEmpty.classList.remove("hidden");
    els.packetDetail.classList.add("hidden");
    els.flowDetail.classList.add("hidden");
    return;
  }

  els.detailEmpty.classList.add("hidden");
  els.flowDetail.classList.add("hidden");
  els.packetDetail.classList.remove("hidden");

  els.detailTag.textContent = pkt.protocol_badge;
  els.detailTag.style.color = pkt.color;
  els.detailTag.style.background = `${pkt.color}22`;

  const sec = pkt.security || { level: "info", label: "Normal" };
  els.detailSec.textContent = sec.label;
  els.detailSec.className = `sec-tag sec-${sec.level || "info"}`;

  els.detailTitle.textContent = pkt.story.title;
  els.fromIcon.innerHTML = getActorIcon(pkt.who_from);
  els.toIcon.innerHTML = getActorIcon(pkt.who_to);
  els.detailFrom.textContent = pkt.who_from;
  els.detailTo.textContent = pkt.who_to;
  els.detailSpeed.textContent = pkt.delta_human.replace(/\s*\(.*\)/, "");

  els.detailWhat.textContent = pkt.story.what_happened;
  els.detailAnalogy.textContent = pkt.story.analogy;
  els.detailNext.textContent = pkt.story.next_expected;

  els.detailWiresharkRaw.textContent = `#${pkt.id} | ${pkt.wireshark_equiv} | ${pkt.byte_len} ${tr.bytesUnit}`;
  els.layersContainer.innerHTML = pkt.layers
    .map((layer) => {
      const kvs = layer.fields
        .map((f) => `
          <div class="kv-row">
            <strong>${escapeHtml(f.label_human)}</strong>
            <span>${escapeHtml(f.meaning_human)} (${escapeHtml(f.raw_value)})</span>
          </div>
        `)
        .join("");
      return `
        <div class="layer-box">
          <div class="layer-box-head">
            <span>${escapeHtml(layer.layer_title)}</span>
            <span>${escapeHtml(layer.protocol_friendly)}</span>
          </div>
          <p>${escapeHtml(layer.explanation)}</p>
          <div class="kv-list">${kvs}</div>
        </div>
      `;
    })
    .join("");
}

function renderScenarios() {
  const tr = t();
  els.scenarioGrid.innerHTML = state.scenarios
    .map((sc) => `
      <button class="scenario-card" data-scenario-id="${escapeHtml(sc.id)}" type="button">
        <h3>${escapeHtml(sc.title)}</h3>
        <p>${escapeHtml(sc.subtitle)}</p>
        <span class="scenario-count">${escapeHtml(tr.exampleTag(sc.count))}</span>
      </button>
    `)
    .join("");
}

function renderDevices() {
  const tr = t();
  if (!state.devices.length) {
    els.devicesGrid.innerHTML = `<div class="empty-card"><p>${escapeHtml(tr.noDevices)}</p></div>`;
    return;
  }
  els.devicesGrid.innerHTML = state.devices
    .map((d) => {
      const role = d.is_self ? tr.selfTag : d.is_router ? tr.routerTag : tr.otherTag;
      const title = d.hostname || d.vendor || d.ip || d.mac;
      const subParts = [role, d.ip, d.mac, d.vendor].filter(Boolean);
      return `
        <div class="device-row">
          <div>
            <div class="device-name">${escapeHtml(title)}</div>
            <div class="device-sub">${escapeHtml(subParts.join(" · "))}</div>
          </div>
          <div class="device-count">${escapeHtml(tr.pktUnit(d.packet_count))}</div>
        </div>
      `;
    })
    .join("");
}

function renderAll() {
  updateCountsAndStatus();
  renderSidebar();
  renderDetail();
  renderScenarios();
  renderDevices();
}

async function bootstrap() {
  const res = await fetch("/api/bootstrap");
  let data = await res.json();
  const savedLang = localStorage.getItem("packetplain_lang");
  if ((savedLang === "en" || savedLang === "vi") && savedLang !== data.lang) {
    const langRes = await fetch("/api/lang", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ lang: savedLang }),
    });
    if (langRes.ok) {
      const langData = await langRes.json();
      data = { ...data, ...langData };
    }
  }
  state.lang = data.lang || "en";
  state.promiscuous = data.promiscuous !== undefined ? Boolean(data.promiscuous) : true;
  state.capturing = Boolean(data.capturing);
  state.packets = data.packets || [];
  state.devices = data.devices || [];
  state.scenarios = data.scenarios || [];
  state.sourceMode = state.capturing ? "live" : (state.packets.length > 0 ? "example" : "stopped");
  state.sourceLabel = state.capturing ? (data.interface || "") : "lan_discovery";

  if (data.interfaces && data.interfaces.length > 0) {
    els.ifaceSelect.innerHTML = data.interfaces
      .map((i) => `<option value="${escapeHtml(i.id)}">${escapeHtml(i.name)}</option>`)
      .join("");
    if (data.interface) {
      els.ifaceSelect.value = data.interface;
    }
  } else {
    els.ifaceSelect.innerHTML = `<option value="">${escapeHtml(t().noAdapter)}</option>`;
    els.btnCaptureToggle.disabled = true;
  }

  if (state.packets.length > 0) {
    state.selectedId = state.packets[0].id;
  }
  renderAll();
  connectSSE();
}

function connectSSE() {
  const ev = new EventSource("/api/stream");
  ev.addEventListener("packet", (e) => {
    const payload = JSON.parse(e.data);
    const pkt = payload.packet || payload;
    state.packets.push(pkt);
    if (payload.devices) state.devices = payload.devices;
    if (state.packets.length > 2000) state.packets.shift();
    if (!state.selectedId) state.selectedId = pkt.id;
    renderAll();
  });
  ev.addEventListener("cleared", () => {
    state.packets = [];
    state.devices = [];
    state.selectedId = null;
    state.selectedFlowId = null;
    renderAll();
  });
  ev.addEventListener("status", (e) => {
    const st = JSON.parse(e.data);
    state.capturing = Boolean(st.capturing);
    if (!state.capturing && state.sourceMode === "live") {
      state.sourceMode = "stopped";
    }
    updateCountsAndStatus();
  });
}

// Language switcher (EN <-> VI)
els.btnLangToggle.addEventListener("click", async () => {
  const nextLang = state.lang === "en" ? "vi" : "en";
  els.btnLangToggle.disabled = true;
  let res;
  try {
    res = await fetch("/api/lang", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ lang: nextLang }),
    });
  } catch (err) {
    console.error("Network error calling /api/lang:", err);
    showToast(t().connectFailed);
    els.btnLangToggle.disabled = false;
    return;
  }

  try {
    if (res.status === 404) {
      showToast(state.lang === "vi" ? "Máy chủ đang chạy bản cũ. Hãy đóng cửa sổ cũ và mở lại Launch_PacketPlain.bat." : "Outdated server detected. Please close old windows and restart Launch_PacketPlain.bat.");
      return;
    }
    const data = await res.json();
    if (!res.ok || !data.ok) {
      showToast(data?.error || t().connectFailed);
      return;
    }
    state.lang = data.lang;
    localStorage.setItem("packetplain_lang", state.lang);
    state.packets = data.packets || [];
    state.devices = data.devices || [];
    state.scenarios = data.scenarios || [];
    renderAll();
    showToast(t().toastLangSwitched);
  } catch (err) {
    console.error("Error applying language switch:", err);
    showToast(state.lang === "vi" ? "Không thể chuyển ngôn ngữ cho dữ liệu hiện tại." : "Could not switch language for current view.");
  } finally {
    els.btnLangToggle.disabled = false;
  }
});

// Capture Scope toggle (Whole Wi-Fi / VLAN vs My Device Only)
els.btnScopeToggle.addEventListener("click", () => {
  state.promiscuous = !state.promiscuous;
  applyStaticUIText();
  if (state.capturing) {
    showToast(state.lang === "vi" ? "Hãy dừng và bật lại theo dõi để áp dụng phạm vi mới." : "Stop and restart monitoring to apply the new scope.");
  }
});

els.feedList.addEventListener("click", (e) => {
  const item = e.target.closest(".feed-item");
  if (!item) return;
  if (state.viewMode === "stories") {
    state.selectedFlowId = item.dataset.flowId;
  } else {
    state.selectedId = Number(item.dataset.id);
  }
  renderSidebar();
  renderDetail();
});

els.feedList.addEventListener("keydown", (e) => {
  if (state.viewMode !== "steps" || !["ArrowDown", "ArrowUp"].includes(e.key) || state.filtered.length === 0) return;
  e.preventDefault();
  const idx = state.filtered.findIndex((p) => p.id === state.selectedId);
  const next = e.key === "ArrowDown" ? Math.min(state.filtered.length - 1, idx + 1) : Math.max(0, idx - 1);
  state.selectedId = state.filtered[next].id;
  renderSidebar();
  renderDetail();
});

els.modeSteps.addEventListener("click", () => {
  state.viewMode = "steps";
  els.modeSteps.classList.add("active");
  els.modeStories.classList.remove("active");
  renderSidebar();
  renderDetail();
});

els.modeStories.addEventListener("click", () => {
  state.viewMode = "stories";
  els.modeStories.classList.add("active");
  els.modeSteps.classList.remove("active");
  renderSidebar();
  renderDetail();
});

els.pills.forEach((pill) => {
  pill.addEventListener("click", () => {
    els.pills.forEach((p) => p.classList.remove("active"));
    pill.classList.add("active");
    state.category = pill.dataset.cat;
    renderSidebar();
    renderDetail();
  });
});

els.searchInput.addEventListener("input", (e) => {
  state.query = e.target.value;
  renderSidebar();
  renderDetail();
});

els.btnCaptureToggle.addEventListener("click", async () => {
  const tr = t();
  if (state.capturing) {
    await fetch("/api/capture/stop", { method: "POST" });
    state.capturing = false;
    state.sourceMode = "stopped";
    updateCountsAndStatus();
    return;
  }
  const iface = els.ifaceSelect.value;
  if (!iface) {
    showToast(tr.toastNoIface);
    return;
  }
  await fetch("/api/packets/clear", { method: "POST" });
  const res = await fetch("/api/capture/start", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ interface: iface, promiscuous: state.promiscuous }),
  });
  const data = await res.json();
  if (!res.ok || !data.ok) {
    showToast(data.error || data.message || tr.captureFailed);
    return;
  }
  state.capturing = true;
  state.sourceMode = "live";
  updateCountsAndStatus();
  showToast(state.promiscuous ? tr.toastStartedVlan : tr.toastStartedSelf);
});

els.btnClear.addEventListener("click", async () => {
  await fetch("/api/packets/clear", { method: "POST" });
  state.packets = [];
  state.devices = [];
  state.selectedId = null;
  state.selectedFlowId = null;
  renderAll();
});

els.pcapUpload.addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  const buf = await file.arrayBuffer();
  const res = await fetch("/api/upload", {
    method: "POST",
    headers: { "X-Filename": encodeURIComponent(file.name) },
    body: buf,
  });
  const data = await res.json();
  e.target.value = "";
  if (!res.ok || !data.ok) {
    showToast(data.error || t().openFileFailed);
    return;
  }
  state.packets = data.packets || [];
  state.devices = data.devices || [];
  state.selectedId = state.packets[0]?.id ?? null;
  state.selectedFlowId = null;
  state.capturing = false;
  state.sourceMode = "file";
  state.sourceLabel = file.name;
  renderAll();
});

els.btnScenarioModal.addEventListener("click", () => els.scenarioModal.classList.remove("hidden"));
els.btnCloseModal.addEventListener("click", () => els.scenarioModal.classList.add("hidden"));
els.scenarioModal.addEventListener("click", (e) => {
  if (e.target === els.scenarioModal) els.scenarioModal.classList.add("hidden");
});

els.btnDevicesModal.addEventListener("click", () => {
  renderDevices();
  els.devicesModal.classList.remove("hidden");
});
els.btnCloseDevices.addEventListener("click", () => els.devicesModal.classList.add("hidden"));
els.devicesModal.addEventListener("click", (e) => {
  if (e.target === els.devicesModal) els.devicesModal.classList.add("hidden");
});

els.scenarioGrid.addEventListener("click", async (e) => {
  const card = e.target.closest(".scenario-card");
  if (!card) return;
  const id = card.dataset.scenarioId;
  const res = await fetch(`/api/scenarios/${encodeURIComponent(id)}`, { method: "POST" });
  const data = await res.json();
  if (data.ok) {
    state.packets = data.packets || [];
    state.devices = data.devices || [];
    state.selectedId = state.packets[0]?.id ?? null;
    state.selectedFlowId = null;
    state.capturing = false;
    state.sourceMode = "example";
    state.sourceLabel = id;
    els.scenarioModal.classList.add("hidden");
    renderAll();
  }
});

bootstrap().catch((err) => {
  console.error(err);
  showToast(t().connectFailed);
});
