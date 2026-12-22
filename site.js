const lang = new URLSearchParams(location.search).get("lang") === "en" ? "en" : "ko";
const english = lang === "en";
const translate = (ko, en) => english ? en : ko;
const language = document.querySelector("#language");

document.documentElement.lang = lang;
language.value = lang;
if (english) {
  document.title = "Rust Suite — Desktop proxy for developers and AI agents";
  document.querySelector('meta[name="description"]').content =
    "Inspect HTTP, WebSocket, TCP and UDP traffic, connect AI clients over MCP and create Android virtual devices in Rust Suite 0.5.0 for Windows, macOS and Linux.";
  document.querySelector(".avd-preview img").src = "assets/readme-mobile-en.png";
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
const section = document.querySelector("#workspace-preview");
const workspace = document.querySelector(".workspace");
const host = document.querySelector(".app-host");
const frame = document.querySelector("#desktop");
const expand = document.querySelector("#expand");
const fit = document.querySelector("#fit");
const pan = document.querySelector("#pan");
const canvasArea = document.querySelector(".canvas-area");
const phone = matchMedia("(max-width: 700px)");
const tools = [...document.querySelectorAll("[data-tool]")];
const reduce = matchMedia("(prefers-reduced-motion: reduce)");
const demoPage = new URL("demo/", location.href);
demoPage.searchParams.set("v", "0.5.0");
const initialTool = new URLSearchParams(location.search).get("view");
if (tools.some(tool => tool.dataset.tool === initialTool)) demoPage.searchParams.set("view", initialTool);
if (english) demoPage.searchParams.set("lang", "en");
document.querySelector(".standalone").href = demoPage;
let ready = false;
let pending = initialTool === "avd" ? "avd" : null;
let deviceDialog = false;

function selectTool(tool) {
  for (const item of tools) item.setAttribute("aria-pressed", String(item.dataset.tool === tool));
}
function requestTool(tool) {
  selectTool(tool === "avd" ? "mobile" : tool);
  if (ready) {
    frame.contentWindow.postMessage({type: "rs-select", tool}, location.origin);
  } else {
    pending = tool;
  }
}
for (const item of tools) item.addEventListener("click", () => {
  if (expand.getAttribute("aria-pressed") === "false" && Math.abs(section.getBoundingClientRect().top)>5) {
    section.scrollIntoView({block:"start"});
  }
  host.scrollLeft = 0;
  requestTool(item.dataset.tool);
});

function setExpanded(value) {
  document.documentElement.classList.toggle("expanded", value);
  expand.setAttribute("aria-pressed", String(value));
  const label = value ? translate("축소", "Exit fullscreen") : translate("전체 화면", "Fullscreen");
  expand.setAttribute("aria-label", label);
  expand.querySelector("span").textContent = label;
  expand.querySelector("use").setAttribute("href", "assets/icons.svg?v=5#" + (value ? "minimize" : "expand"));
  resizeFrame();
}
function closeExpanded() {
  if (!document.documentElement.classList.contains("expanded")) return;
  if (document.fullscreenElement === workspace) document.exitFullscreen().catch(() => {});
  setExpanded(false);
  expand.focus({preventScroll:true});
}
expand.addEventListener("click", () => {
  if (document.documentElement.classList.contains("expanded")) return closeExpanded();
  setExpanded(true);
  // The in-page expansion also works on mobile browsers without the Fullscreen API.
  if (document.fullscreenEnabled) workspace.requestFullscreen().catch(() => {});
});
document.addEventListener("fullscreenchange", () => setExpanded(document.fullscreenElement === workspace));
document.addEventListener("keydown", event => {
  if (event.key === "Escape") closeExpanded();
});
let fitted = initialTool === "mobile" || initialTool === "avd";
fit.addEventListener("click", () => {
  fitted = !fitted;
  host.scrollLeft = 0;
  resizeFrame();
});
function resizeFrame() {
  const width = host.clientWidth, height = host.clientHeight;
  if (!width || !height) return;
  const minScale = phone.matches && deviceDialog ? Math.min(1, width / 500) :
    phone.matches && !fitted ? .78 : 0;
  const scale = Math.min(1, Math.max(minScale, width / 1090), height / 630);
  const frameWidth = Math.max(1090,Math.floor(width / scale));
  canvasArea.style.width = Math.floor(frameWidth * scale) + "px";
  frame.style.width = frameWidth + "px";
  frame.style.height = Math.floor(height / scale) + "px";
  frame.style.transform = "scale(" + scale + ")";
  fit.setAttribute("aria-pressed", String(fitted));
  const fitLabel = fitted ? translate("확대", "Zoom in") : translate("화면 맞춤", "Fit to width");
  fit.setAttribute("aria-label", fitLabel);
  fit.querySelector("span").textContent = fitLabel;
  const overflow = Math.max(0, Math.floor(frameWidth * scale) - width);
  pan.hidden = !phone.matches || overflow < 2;
  pan.max = overflow;
  pan.style.setProperty("--thumb-width", (width / (width + overflow) * 100) + "%");
  pan.value = host.scrollLeft;
  if (phone.matches && deviceDialog) host.scrollLeft = overflow / 2;
  fit.querySelector("use").setAttribute("href", "assets/icons.svg?v=5#" + (fitted ? "zoom-in" : "zoom-out"));
}
host.addEventListener("scroll", () => { pan.value = host.scrollLeft; }, {passive:true});
pan.addEventListener("input", () => { host.scrollLeft = pan.valueAsNumber; });
new ResizeObserver(resizeFrame).observe(host);
setExpanded(false);
window.addEventListener("message", event => {
  if (event.origin !== location.origin || event.source !== frame.contentWindow) return;
  if (event.data?.type === "rs-ready") {
    ready = true;
    if (pending) requestTool(pending);
    pending = null;
    workspace.classList.add("ready");
  }
  if (event.data?.type === "rs-view" && !pending) selectTool(event.data.tool);
  if (event.data?.type === "rs-device-dialog") {
    deviceDialog = event.data.open;
    fit.disabled = deviceDialog;
    if (!deviceDialog) host.scrollLeft = 0;
    resizeFrame();
  }
  if (event.data?.type === "rs-escape") closeExpanded();
});
function mountWorkspace() {
  demoPage.searchParams.set("embed", "1");
  if (phone.matches) demoPage.searchParams.set("compact", "1");
  if (!frame.hasAttribute("src")) frame.src = demoPage.href;
}
const near = new IntersectionObserver(entries => {
  if (entries.some(entry => entry.isIntersecting)) {
    mountWorkspace();
    near.disconnect();
  }
}, {rootMargin:"240px"});
near.observe(section);

let updating = false;
function compose() {
  updating = false;
  const distance = section.getBoundingClientRect().top;
  const progress = Math.max(0, Math.min(1, 1 - distance / hero.offsetHeight));
  const p = reduce.matches ? 1 : progress;
  hero.style.setProperty("--copy-shift", -progress * (reduce.matches ? 0 : 54) + "px");
  hero.style.setProperty("--copy-fade", Math.max(0, 1 - progress * 2.8));
  hero.style.setProperty("--copy-visible", progress >= .36 ? "hidden" : "visible");
  hero.style.setProperty("--type-opacity", Math.max(0, 1 - progress * 1.85));
  hero.style.setProperty("--type-scale", 1 + progress * (reduce.matches ? 0 : .16));
  hero.style.setProperty("--stage-opacity", 1 - Math.min(1, progress * 1.06) ** 2);
  workspace.classList.toggle("settled", distance <= 1);
  workspace.style.setProperty("--tilt", (1-p)*10 + "deg");
  workspace.style.setProperty("--zoom", 1 - .19*(1-p));
}
function onScroll() {
  if (updating) return;
  updating = true;
  requestAnimationFrame(compose);
}
window.addEventListener("scroll", onScroll, {passive:true});
window.addEventListener("resize", onScroll);
reduce.addEventListener("change", onScroll);
compose();
document.querySelectorAll("[data-preview]").forEach(link => {
  const url = new URL(location.href);
  url.searchParams.set("view", link.dataset.preview);
  url.hash = "workspace-preview";
  link.href = url.href;
  link.addEventListener("click", event => {
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    host.scrollLeft = 0;
    requestTool(link.dataset.preview);
    section.scrollIntoView({block:"start"});
  });
});
const gallery = document.querySelector(".gallery");
if (location.hash === "#features") gallery.open = true;
const jump = document.querySelector("#try-view");
jump.addEventListener("click", () => {
  const view = document.querySelector("[data-view][aria-selected=true]").dataset.view;
  host.scrollLeft = 0;
  requestTool(view === "http" ? "proxy" : view);
});

const views = {
  http: {
    caption: translate(
      "히스토리에서 요청을 고르면 서버 응답과 주요 필드를 나란히 확인할 수 있습니다.",
      "Select a request to see the server response and its fields side by side."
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
    alt: translate("영수증 요청 #323을 조회한 MCP 활동 기록", "MCP activity showing the lookup for receipt request #323")
  }
};
const tabs = [...document.querySelectorAll(".screen-tabs button")];
const screen = document.querySelector("#screen");
const viewImage = document.querySelector("#view-img");
const tryView = document.querySelector("#try-view");

function selectView(tab) {
  tabs.forEach(button => {
    button.setAttribute("aria-selected", String(button === tab));
    button.tabIndex = button === tab ? 0 : -1;
  });
  const view = tab.dataset.view;
  tryView.href = "#workspace-preview";
  const protocol = view.toUpperCase();
  tryView.querySelector("span").textContent = translate(protocol + " 화면 직접 열기", "Open " + protocol + " in the web demo");
  screen.setAttribute("aria-labelledby", tab.id);
  viewImage.src = "assets/readme-" + view + "-" + lang + ".png?v=050";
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
    enlarged.src = button.dataset.source || source.src;
    enlarged.alt = button.dataset.source ? translate("Rust Suite의 통신 경로와 읽기 전용 MCP 연동 구조", "Rust Suite traffic flow and read-only MCP architecture") : source.alt;
    document.querySelector("#source-caption").textContent = source === viewImage
      ? document.querySelector('[role="tab"][aria-selected="true"]').textContent.trim()
      : translate("Rust Suite 아키텍처", "Rust Suite architecture");
    document.querySelector("#full-img").href = enlarged.src;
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
