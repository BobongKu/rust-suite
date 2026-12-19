const lang = new URLSearchParams(location.search).get("lang") === "en" ? "en" : "ko";
const english = lang === "en";
const translate = (ko, en) => english ? en : ko;
const language = document.querySelector("#language");

document.documentElement.lang = lang;
language.value = lang;
if (english) {
  document.title = "Rust Suite — Desktop proxy for developers and AI agents";
  document.querySelector('meta[name="description"]').content =
    "Capture HTTP, WebSocket, TCP and UDP traffic with Rust Suite. Review requests with your AI assistant over MCP on Windows, macOS and Linux.";
  document.querySelectorAll("[data-en]").forEach(element => {
    element.textContent = element.dataset.en;
  });
  document.querySelectorAll("[data-label]").forEach(element => {
    element.setAttribute("aria-label", element.dataset.label);
  });
  document.querySelectorAll("[data-alt]").forEach(element => {
    element.alt = element.dataset.alt;
  });
  document.querySelectorAll("[data-guide]").forEach(link => {
    const url = new URL(link.href);
    url.pathname = url.pathname.replace("README.ko.md", "README.md");
    url.hash = link.dataset.guide.split("|")[1] || "";
    link.href = url;
  });
}
language.addEventListener("change", () => {
  const url = new URL(location.href);
  url.searchParams.set("lang", language.value);
  location.assign(url);
});

const toggle = document.querySelector(".toggle");
const menu = document.querySelector("#nav-links");
function closeMenu() {
  toggle.setAttribute("aria-expanded", "false");
  menu.classList.remove("open");
}
toggle.addEventListener("click", () => {
  toggle.setAttribute("aria-expanded", String(menu.classList.toggle("open")));
});
document.addEventListener("click", event => {
  if (!toggle.contains(event.target)) closeMenu();
});
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && menu.classList.contains("open")) {
    closeMenu();
    toggle.focus();
  }
});

const hero = document.querySelector(".hero");
const stack = document.querySelector(".stack");
const motion = matchMedia("(prefers-reduced-motion: no-preference) and (pointer: fine)");
hero.addEventListener("pointermove", event => {
  if (!motion.matches) return;
  const bounds = hero.getBoundingClientRect();
  const fractionX = (event.clientX - bounds.left) / bounds.width - .5;
  const fractionY = (event.clientY - bounds.top) / bounds.height - .5;
  stack.style.setProperty("--offset-x", fractionX * 18 + "px");
  stack.style.setProperty("--offset-y", fractionY * 16 + "px");
});
hero.addEventListener("pointerleave", () => {
  stack.style.removeProperty("--offset-x");
  stack.style.removeProperty("--offset-y");
});

const views = {
  http: {
    caption: translate(
      "주문은 접수됐지만 영수증이 열리지 않았다면, 해당 요청 옆에서 서버가 돌려준 이유를 확인하세요.",
      "Checkout succeeded, but the receipt didn’t open. Select the receipt request and read the reason in the response."
    ),
    alt: translate("영수증 요청과 409 응답이 나란히 보이는 HTTP 히스토리", "HTTP history showing a receipt request and its 409 response")
  },
  udp: {
    caption: translate(
      "같은 19바이트가 돌아왔습니다. 데이터그램마다 송수신 방향, 프로세스, 상대 주소와 본문을 확인하세요.",
      "The same 19 bytes came back. Check the direction, process, peer and payload for each datagram."
    ),
    alt: translate("데이터그램 히스토리의 송신과 수신 기록", "UDP history with a sent datagram and its reply")
  },
  mcp: {
    caption: translate(
      "AI가 조회한 도구와 결과를 한곳에서 살펴보고, 답변에 사용한 HTTP 기록을 바로 열어 보세요.",
      "Review the calls your assistant made and open the HTTP exchange it used to answer your question."
    ),
    alt: translate("AI가 HTTP 기록을 조회한 두 건의 MCP 호출", "Two read-only MCP lookups in the activity log")
  }
};
const tabs = [...document.querySelectorAll(".screen-tabs button")];
const screen = document.querySelector("#screen");
const viewImage = document.querySelector("#view-img");
function selectView(tab) {
  tabs.forEach(button => {
    button.setAttribute("aria-selected", String(button === tab));
    button.tabIndex = button === tab ? 0 : -1;
  });
  const view = tab.dataset.view;
  screen.setAttribute("aria-labelledby", tab.id);
  viewImage.src = "assets/readme-" + view + "-" + lang + ".png";
  viewImage.alt = views[view].alt;
  document.querySelector("#view-caption").textContent = views[view].caption;
}
tabs.forEach((tab, position) => {
  tab.addEventListener("click", () => selectView(tab));
  tab.addEventListener("keydown", event => {
    const destinations = {
      ArrowLeft: (position + tabs.length - 1) % tabs.length,
      ArrowRight: (position + 1) % tabs.length,
      Home: 0,
      End: tabs.length - 1
    };
    const next = tabs[destinations[event.key]];
    if (!next) return;
    event.preventDefault();
    selectView(next);
    next.focus();
  });
});
selectView(tabs[0]);

const lightbox = document.querySelector("#lightbox");
const enlarged = document.querySelector("#enlarged");
document.querySelectorAll(".image-open").forEach(button => {
  button.addEventListener("click", () => {
    const source = button.querySelector("img");
    enlarged.src = source.src;
    enlarged.alt = source.alt;
    document.querySelector("#source-caption").textContent = source === viewImage
      ? document.querySelector('[role="tab"][aria-selected="true"]').textContent.trim()
      : translate("Rust Suite 아키텍처", "Rust Suite architecture");
    document.querySelector("#full-img").href = source.src;
    lightbox.showModal();
    lightbox.querySelector(".image-viewer").scrollLeft = 0;
  });
});
document.querySelectorAll("dialog").forEach(dialog => {
  dialog.querySelector(".dismiss").addEventListener("click", () => dialog.close());
  dialog.addEventListener("click", event => {
    if (event.target !== dialog) return;
    const box = dialog.getBoundingClientRect();
    if (event.clientX < box.left || event.clientX > box.right ||
        event.clientY < box.top || event.clientY > box.bottom) dialog.close();
  });
});

// The sample is the local checkout captured in the product screenshot.
const entries = [
  {
    request: "POST /api/checkout",
    status: "201 Created",
    body: { orderId: 42 },
    note: translate("서버가 42번 주문을 만들었습니다. 주문 조회를 선택해 결제 상태를 확인하세요.",
      "The server created order 42. Select the order lookup to check its payment status.")
  },
  {
    request: "GET /api/orders/42",
    status: "200 OK",
    body: { id: 42, status: "paid" },
    note: translate("결제는 끝났습니다. 영수증을 가져오는 마지막 요청도 확인해 보세요.",
      "Payment went through. Check the last request to see if the receipt is ready.")
  },
  {
    request: "GET /api/orders/42/receipt",
    status: "409 Conflict",
    body: { error: "receipt_pending", orderId: 42, retryAfterSeconds: 5 },
    note: translate("영수증은 아직 준비 중입니다. 서버는 5초 후에 다시 요청하라고 안내했습니다.",
      "The receipt is still being prepared. The server asks the client to retry in five seconds.")
  }
];
const demo = document.querySelector("#demo");
const requests = document.querySelector("#requests");
function showEntry(entry, current) {
  for (const row of requests.children) row.setAttribute("aria-pressed", String(row === current));
  document.querySelector("#status").textContent = entry.status;
  document.querySelector("#payload").textContent = JSON.stringify(entry.body, null, 2);
  document.querySelector("#explain").textContent = entry.note;
}
entries.forEach(entry => {
  const button = document.createElement("button");
  const [method, path] = entry.request.split(" ");
  const label = document.createElement("strong");
  const route = document.createElement("span");
  const code = document.createElement("b");
  label.textContent = method;
  route.textContent = path;
  code.textContent = entry.status.slice(0,3);
  code.classList.toggle("pending", entry.status.startsWith("409"));
  button.append(label, route, code);
  button.addEventListener("click", () => showEntry(entry, button));
  requests.append(button);
});
document.querySelector("#try").addEventListener("click", () => {
  showEntry(entries[0], requests.firstElementChild);
  demo.showModal();
  requests.firstElementChild.focus({preventScroll:true});
  demo.scrollTop = 0;
});
