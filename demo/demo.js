// Local fixtures only. Time advances when the visitor chooses a retry delay.
const $ = selector => document.querySelector(selector);
const url = new URL(location.href);
const modes = ["http", "tcp", "udp", "mcp"];
let mode = modes.includes(url.searchParams.get("view")) ? url.searchParams.get("view") : "http";
let english = url.searchParams.get("lang") === "en";
const t = (ko, en) => english ? en : ko;
const icon = name => "../assets/sim-icons.svg#" + name;
const byteLength = text => new TextEncoder().encode(text).length;
const records = {http: [], tcp: [], udp: [], mcp: []};
const selected = {};
const drafts = {tcp: "ping", udp: "Rust Suite UDP demo"};
const formats = new Set();
const control = $("#control");
const choice = $("#choice");
const message = $("#message");
const search = $("#query");
const run = $("#run");
const follow = $("#follow");
const format = $("#format");
const body = $("#rows");
const reduced = matchMedia("(prefers-reduced-motion: reduce)");
let order = 42;
let clock = 0;
let queue = [];
let timer;
let paused = false;
let question = "receipt";

function localize() {
  document.documentElement.lang = t("ko", "en");
  document.title = t("Rust Suite 시뮬레이터", "Rust Suite Simulator");
  $("#language").value = document.documentElement.lang;
  for (const node of document.querySelectorAll("[data-en]")) {
    node.dataset.ko ??= node.textContent;
    node.textContent = t(node.dataset.ko, node.dataset.en);
  }
  for (const node of document.querySelectorAll("[data-label]")) {
    node.dataset.koLabel ??= node.getAttribute("aria-label");
    node.setAttribute("aria-label", t(node.dataset.koLabel, node.dataset.label));
  }
  const home = t("../", "../?lang=en");
  $("#home").href = home;
  $("#guide").href = home + "#features";
  $("#install").href = home + "#download";
  search.placeholder = t("검색", "Search");
  message.placeholder = t("메시지 입력", "Enter a message");
}

function animateFlow() {
  if (reduced.matches) return;
  document.querySelectorAll(".wire b").forEach((point, index) => {
    for (const animation of point.getAnimations()) animation.cancel();
    point.animate([
      {left: "0%", opacity: 0}, {opacity: 1, offset: .12},
      {opacity: 1, offset: .88}, {left: "100%", opacity: 0}
    ], {duration: 320, delay: index * 250, easing: "ease-in-out"});
  });
}

function record(type, entry) {
  const rows = records[type];
  entry.id = (rows.at(-1)?.id ?? (type === "http" ? 101 : 0)) + 1;
  rows.push(entry);
  selected[type] = entry;
  if (rows.length > 80) rows.shift();
}

const status = {200: "200 OK", 201: "201 Created", 409: "409 Conflict"};
const base = () => "/api/orders/" + order;
function receipt() {
  const seconds = Math.max(0, 5 - clock);
  return {
    method: "GET", path: base() + "/receipt", code: seconds ? 409 : 200, clock,
    data: seconds
      ? {error: "receipt_pending", orderId: order, retryAfterSeconds: seconds}
      : {orderId: order, receiptId: "RS-" + order, status: "ready"}
  };
}
function startOrder(animated) {
  clearTimeout(timer);
  records.http.length = 0;
  records.mcp.length = 0;
  paused = false;
  clock = 0;
  question = "receipt";
  queue = [
    {method: "GET", path: "/api/menu", code: 200, data: {item: "Latte", price: 4500}},
    {method: "GET", path: "/api/cart", code: 200, data: {item: "Latte", quantity: 1}},
    {method: "POST", path: "/api/checkout", code: 201, request: {cartId: 7}, data: {orderId: order}},
    {method: "GET", path: base(), code: 200, data: {id: order, status: "paid"}},
    receipt()
  ];
  if (animated) tick();
  else finishOrder();
}
function finishOrder() {
  clearTimeout(timer);
  while (queue.length) record("http", queue.shift());
  paused = false;
}
function tick() {
  record("http", queue.shift());
  animateFlow();
  render();
  if (queue.length) timer = setTimeout(tick, 630);
}

// Each sample exchange has a single outgoing and a single incoming message.
function exchange(type, text) {
  const udp = type === "udp";
  const out = udp ? text : JSON.stringify({message: text});
  const back = udp ? text : JSON.stringify({message: text, status: "captured"});
  record(type, {outgoing: true, payload: out, peer: udp ? "echo.test:64502" : "rustsuite/demo/ping"});
  record(type, {outgoing: false, payload: back, peer: udp ? "echo.test:64502" : "rustsuite/demo/ack"});
}
function ask(kind, reference) {
  const history = records.http;
  const source = reference ?? (kind === "payment" ? history.find(row => row.path === base())
    : kind === "checkout" ? history.find(row => row.method === "POST") : history.at(-1));
  record("mcp", {tool: "list_proxy_history", args: {limit: 10}, size: Math.min(history.length, 10)});
  record("mcp", {tool: "get_http_message", args: {id: source.id}, source});
}
function explanation(row) {
  if (row.code === 409) {
    const n = row.data.retryAfterSeconds;
    return t("영수증을 준비 중입니다. 서버는 " + n + "초 뒤에 다시 조회하라고 안내했습니다.",
      "The receipt is being prepared. This response asks you to retry after " + n + (n === 1 ? " second." : " seconds."));
  }
  if (row.data.receiptId) return t("영수증 " + row.data.receiptId + " 발급이 끝났습니다.",
    "Receipt " + row.data.receiptId + " is ready.");
  if (row.data.status === "paid") return t(order + "번 주문의 결제가 완료됐습니다.", "Payment for order " + order + " went through.");
  if (row.code === 201) return t("서버가 " + order + "번 주문을 만들었습니다.", "The server created order " + order + ".");
  if (row.path === "/api/cart") return t("장바구니에 라테가 한 잔 있습니다.", "The cart contains one latte.");
  return t("주문 에이전트가 메뉴와 가격을 확인했습니다.", "The agent checked the menu and price.");
}

function options(label, list, value) {
  choice.setAttribute("aria-label", label);
  choice.replaceChildren(...list.map(([key, text]) => new Option(text, String(key))));
  choice.value = String(value);
  choice.parentElement.hidden = false;
}
function action(name, symbol) {
  $("#run use").setAttribute("href", icon(symbol));
  $("#run span").textContent = name;
}
function scenario() {
  const http = mode === "http";
  const mcp = mode === "mcp";
  const udp = mode === "udp";
  const waiting = records.http.at(-1).code === 409;
  choice.parentElement.hidden = true;
  message.hidden = message.disabled = http || mcp;
  run.disabled = false;
  $("#from").textContent = http || mcp ? t("AI 에이전트", "AI agent") : t("클라이언트", "Client");
  $("#to").textContent = http ? t("주문 API", "Order API") : mcp ? t("HTTP 기록", "HTTP log")
    : udp ? t("에코 서버", "Echo server") : t("MQTT 브로커", "MQTT broker");
  if (http) {
    if (queue.length) {
      $("#task").textContent = t("에이전트의 주문 따라가기", "Follow the agent’s order");
      $("#hint").textContent = paused ? t("기록을 선택해 요청과 응답을 살펴보세요.", "Select a request to review its response.")
        : t("주문 요청이 들어오면 프록시 히스토리에 한 줄씩 표시됩니다.", "Watch the requests appear as the agent places an order.");
      action(paused ? t("캡처 계속", "Resume") : t("잠시 멈춤", "Pause"), paused ? "play" : "pause");
    } else if (waiting) {
      $("#task").textContent = t("결제는 됐는데 영수증은 왜 안 왔을까요?", "Why is the receipt missing?");
      const remaining = 5 - clock;
      $("#hint").textContent = clock
        ? t("아직 준비 중입니다. 새 응답에 표시된 시간만큼 기다린 뒤 다시 조회해 보세요.",
          "Still pending. Check the new wait time in the latest response and try again.")
        : t("409 응답에서 대기 시간을 확인하고 몇 초 뒤에 다시 조회할지 고르세요.",
          "Read the 409 response and choose how many seconds to wait before retrying.");
      options(t("모의 대기 시간", "Simulated wait"), [1,2,3,4,5].map(n =>
        [n, t(n + "초 뒤", "After " + n + (n === 1 ? " second" : " seconds"))]), remaining);
      action(t("영수증 다시 조회", "Retry receipt"), "refresh-cw");
    } else {
      $("#task").textContent = t("영수증이 도착했습니다", "Your receipt is ready");
      $("#hint").textContent = t(clock + "초 뒤 같은 요청이 성공했습니다. 409와 200 응답을 비교해 보세요.",
        "The same request succeeded after " + clock + " seconds. Compare the 409 and 200 responses.");
      action(t("새 주문 실행", "Place another order"), "play");
    }
  } else if (mcp) {
    $("#task").textContent = t("AI가 어떤 기록을 읽었을까요?", "Which records did the AI read?");
    $("#hint").textContent = t("질문을 고르면 예시 답변과 그 근거가 된 HTTP 기록을 볼 수 있습니다.",
      "Pick a question to see a simulated answer and the HTTP exchange behind it.");
    options(t("예시 질문", "Sample question"), [
      ["receipt", t("영수증이 준비됐어?", "Is my receipt ready?")],
      ["payment", t("결제는 성공했어?", "Did payment go through?")],
      ["checkout", t("주문 번호가 뭐야?", "What’s my order number?")]
    ], question);
    action(t("AI에 묻기", "Ask AI"), "messages-square");
  } else {
    $("#task").textContent = udp ? t("돌아온 메시지도 같은 크기일까요?", "Does the same message come back?")
      : t("하나의 TCP 연결에서 오가는 메시지", "Two messages, one TCP connection");
    $("#hint").textContent = udp ? t("메시지를 바꿔 보내고, 에코 서버가 돌려준 내용과 바이트 수를 확인하세요.",
      "Change the message, then compare the echoed payload and byte count.")
      : t("메시지를 보내면 MQTT 브로커가 전달하는 응답을 같은 스트림에서 볼 수 있습니다.",
        "Send a message and read the MQTT reply on the same stream.");
    message.value = drafts[mode];
    run.disabled = !message.value.trim();
    action(t("전송", "Send"), "send");
  }
}

function columns() {
  const result = t("결과", "Result");
  if (mode === "http") return ["#", t("시간", "Time"), t("메서드", "Method"), "URL", t("상태 코드", "Status")];
  if (mode === "mcp") return ["#", t("유형", "Type"), t("작업", "Action"), t("도구", "Tool"), result];
  return ["#", t("크기", "Size"), t("방향", "Direction"), mode === "udp" ? t("대상", "Peer") : t("토픽", "Topic"), result];
}
function fields(row) {
  if (mode === "http") {
    const seconds = 14 + (row.clock ?? 0);
    return [row.id, "12:05:" + seconds + "." + (row.clock == null ? (row.id - 102) * 125 + 100 : 620),
      row.method, row.path, status[row.code]];
  }
  if (mode === "mcp") return [row.id, t("읽기 전용", "Read-only"), row.source ? t("상세", "Detail") : t("목록", "List"),
    row.tool, row.source ? "HTTP #" + row.source.id : t(row.size + "건", row.size + " rows")];
  return [row.id, byteLength(row.payload) + " B", row.outgoing ? "C → S" : "S → C", row.peer,
    row.outgoing ? t("전송 완료", "Sent") : t("수신 완료", "Received")];
}
function cell(value) {
  const node = document.createElement("span");
  node.textContent = value;
  return node;
}
function historyRows() {
  const query = search.value.trim().toLowerCase();
  const all = records[mode];
  const matches = all.filter(row => (fields(row).join(" ") + " " + JSON.stringify(row)).toLowerCase().includes(query));
  if (!matches.includes(selected[mode])) selected[mode] = matches.at(-1);
  $("#count").textContent = query ? matches.length + " / " + all.length : all.length;
  $("#capture").textContent = paused ? t("일시 정지", "Paused") : queue.length ? t("TUN 캡처 중", "TUN capturing") : t("캡처 완료", "Captured");
  $("#capture").hidden = mode !== "http";
  $("#capture").classList.toggle("live", queue.length > 0 && !paused);
  $("#empty").hidden = matches.length > 0;
  $("#labels").replaceChildren(...columns().map(cell));
  body.replaceChildren(...matches.reverse().map(row => {
    const button = document.createElement("button");
    button.type = "button";
    button.append(...fields(row).map(cell));
    if (row.code) {
      const description = cell(status[row.code].slice(3));
      description.className = "reason";
      button.lastChild.replaceChildren(String(row.code), description);
    }
    button.dataset.id = row.id;
    button.dataset.tone = row.code === 409 ? "wait" : row.outgoing ? "sent" : "ok";
    button.setAttribute("aria-pressed", String(row === selected[mode]));
    button.addEventListener("click", () => {
      selected[mode] = row;
      for (const item of body.children) item.setAttribute("aria-pressed", String(item === button));
      inspect();
    });
    return button;
  }));
  $("#log").scrollTop = 0;
  if (selected[mode]) {
    const active = body.querySelector('[aria-pressed="true"]');
    const log = $("#log");
    if (active.getBoundingClientRect().bottom > log.getBoundingClientRect().bottom) {
      log.scrollTop = active.getBoundingClientRect().top - body.getBoundingClientRect().top;
    }
  }
  inspect();
}
function detail(panel, title, tag, value, plain = false) {
  $(panel + "-label").textContent = title;
  $(panel + "-tag").textContent = tag;
  const lines = value.split("\n").map(line => {
    const node = cell(line || " ");
    if (!plain) {
      const colon = line.indexOf(":");
      if (colon > 0) {
        const key = document.createElement("b");
        key.textContent = line.slice(0, colon + 1);
        node.replaceChildren(key, line.slice(colon + 1));
      } else if (line.includes("HTTP/")) {
        node.className = "start-line";
      }
    }
    return node;
  });
  $(panel).replaceChildren(...lines);
}
function inspect() {
  const row = selected[mode];
  $(".inspect").hidden = $(".insight").hidden = !row;
  if (!row) return;
  const alt = formats.has(mode);
  format.setAttribute("aria-pressed", String(alt));
  follow.hidden = false;
  const json = value => JSON.stringify(value, null, alt ? 0 : 2);
  let note;
  if (mode === "http") {
    const request = [row.method + " " + row.path + " HTTP/1.1", "Host: orders.test", "Accept: application/json"];
    if (row.request) request.push("Content-Type: application/json", "", json(row.request));
    const response = ["HTTP/1.1 " + status[row.code], "Content-Type: application/json", "", json(row.data)];
    detail("#left", t("요청", "Request"), "#" + row.id, request.join("\n"));
    detail("#right", t("응답", "Response"), status[row.code], response.join("\n"));
    format.textContent = alt ? t("정렬 보기", "Pretty") : t("원본", "Raw");
    note = explanation(row);
    follow.textContent = t("MCP로 확인", "Check with MCP") + " ↗";
    follow.hidden = queue.length > 0 || ![base(), base() + "/receipt", "/api/checkout"].includes(row.path);
  } else if (mode === "mcp") {
    detail("#left", t("도구 호출", "Tool call"), "#" + row.id, row.tool + "\n\n" + json(row.args));
    const result = row.source ? {id: row.source.id, path: row.source.path, status: row.source.code, body: row.source.data}
      : {returned: row.size};
    detail("#right", t("실행 결과", "Result"), t("읽기 전용", "Read-only"), json(result));
    note = row.source ? t("AI 답변 예시 · ", "Sample answer · ") + explanation(row.source)
      : t("최근 HTTP 기록을 최대 10건까지 조회했습니다.", "Read up to 10 recent HTTP entries.");
    follow.hidden = !row.source;
    follow.textContent = row.source ? t("HTTP #" + row.source.id + " 열기", "Open HTTP #" + row.source.id) + " ↗" : "";
    format.textContent = alt ? t("정렬 보기", "Pretty") : t("원본", "Raw");
  } else {
    const udp = mode === "udp";
    const n = byteLength(row.payload);
    const info = [(udp ? "UDP" : "TCP / MQTT") + "  #" + row.id, row.outgoing ? "Client → Server" : "Server → Client",
      udp ? "Peer: " + row.peer : "Topic: " + row.peer, "Length: " + n + " B"];
    detail("#left", t("메시지 정보", "Message details"), row.outgoing ? "C → S" : "S → C", info.join("\n"));
    const hex = Array.from(new TextEncoder().encode(row.payload), x => x.toString(16).padStart(2, "0")).join(" ");
    const payload = udp ? row.payload : JSON.stringify(JSON.parse(row.payload), null, 2);
    detail("#right", t("본문", "Payload"), n + " B", alt ? hex : payload, true);
    format.textContent = alt ? t("텍스트", "Text") : "Hex";
    note = udp ? t("보낸 " + n + "바이트가 그대로 돌아왔습니다. 두 행을 선택해 본문을 비교하세요.",
      "All " + n + " bytes came back unchanged. Select either row to compare the payloads.")
      : t("ping 토픽으로 보낸 메시지에 대한 응답이 ack 토픽으로 돌아왔습니다.",
        "The reply to the ping message came back on the ack topic.");
    follow.textContent = row.outgoing ? t("응답 보기", "Show reply") : t("보낸 메시지 보기", "Show sent message");
  }
  $("#explain").textContent = note;
}
function render() {
  $(".desk").dataset.view = mode;
  for (const button of document.querySelectorAll("[data-mode]")) {
    button.setAttribute("aria-pressed", String(button.dataset.mode === mode));
  }
  $("#history").textContent = {
    http: t("HTTP 히스토리", "HTTP history"),
    tcp: t("스트림 히스토리", "Stream history"),
    udp: t("데이터그램 히스토리", "Datagram history"),
    mcp: t("MCP 활동", "MCP activity")
  }[mode];
  scenario();
  historyRows();
}

function switchMode(next, source) {
  if (mode === next && !source) return;
  if (queue.length) finishOrder();
  mode = next;
  if (source) selected[mode] = source;
  search.value = "";
  url.searchParams.set("view", mode);
  history.replaceState(null, "", url);
  if (mode === "mcp" && !records.mcp.length) ask(question);
  render();
  animateFlow();
}

control.addEventListener("submit", event => {
  event.preventDefault();
  search.value = "";
  if (mode === "http") {
    if (queue.length) {
      clearTimeout(timer);
      paused = !paused;
      if (paused) render();
      else tick();
      return;
    }
    if (records.http.at(-1).code === 200) {
      order++;
      startOrder(true);
      return;
    }
    clock += Number(choice.value);
    record("http", receipt());
  } else if (mode === "mcp") {
    question = choice.value;
    ask(question);
  } else {
    if (!message.value.trim()) return;
    exchange(mode, message.value);
  }
  animateFlow();
  render();
});
message.addEventListener("input", () => {
  drafts[mode] = message.value;
  run.disabled = !message.value.trim();
});
search.addEventListener("input", historyRows);
format.addEventListener("click", () => {
  if (!formats.delete(mode)) formats.add(mode);
  inspect();
});
follow.addEventListener("click", () => {
  const row = selected[mode];
  if (mode === "mcp") switchMode("http", row.source);
  else if (mode === "http") {
    question = row.path === base() ? "payment" : row.method === "POST" ? "checkout" : "receipt";
    ask(question, row);
    switchMode("mcp");
  } else {
    const pair = records[mode].find(other => other.id === row.id + (row.outgoing ? 1 : -1));
    search.value = "";
    selected[mode] = pair;
    historyRows();
  }
  const current = body.querySelector('[aria-pressed="true"]');
  if (current) {
    current.focus({preventScroll: true});
    current.scrollIntoView({block: "nearest"});
  }
});
$("#reset").addEventListener("click", () => {
  search.value = "";
  formats.delete(mode);
  if (mode === "http") {
    order = 42;
    startOrder(true);
    return;
  }
  records[mode].length = 0;
  if (mode === "mcp") {
    question = "receipt";
    ask(question);
  } else {
    drafts[mode] = mode === "tcp" ? "ping" : "Rust Suite UDP demo";
    exchange(mode, drafts[mode]);
  }
  animateFlow();
  render();
});
document.querySelectorAll("[data-mode]").forEach(button => {
  button.addEventListener("click", () => switchMode(button.dataset.mode));
});
$("#language").addEventListener("change", event => {
  english = event.target.value === "en";
  url.searchParams.set("lang", event.target.value);
  history.replaceState(null, "", url);
  localize();
  render();
});

localize();
exchange("tcp", drafts.tcp);
exchange("udp", drafts.udp);
startOrder(mode === "http");
if (mode !== "http") {
  if (mode === "mcp") ask(question);
  render();
  animateFlow();
}
