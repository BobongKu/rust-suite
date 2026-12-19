// From the app checkout, after npm ci in desktop/web:
// node path/to/preview-source/build.mjs
// The desktop source and its dist/ are never written to.
import { cpSync, readFileSync, writeFileSync, mkdirSync, mkdtempSync, symlinkSync, unlinkSync } from "node:fs";
import { resolve, join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";

const src = dirname(fileURLToPath(import.meta.url));
const web = resolve("desktop/web");
const target = resolve("target");
const modules = join(web, "node_modules");
const require = createRequire(join(web, "package.json"));
const ts = require("typescript");
mkdirSync(target, {recursive:true});
const stage = mkdtempSync(join(target, "pages-build-"));
console.log("Stage", stage);
for (const part of ["src","package.json","tsconfig.json","vite.config.ts","index.html"]) {
  cpSync(join(web, part), join(stage, part), {recursive:true});
}
const read = name => readFileSync(join(stage, name), "utf8").replaceAll("\r\n", "\n");
const write = (name, code) => writeFileSync(join(stage, name), code);
const patch = (name, from, to) => {
  const before = read(name);
  const next = before.replace(from, to);
  if (next === before) throw new Error("Expected desktop source changed: " + name);
  write(name, next);
};

// Import the desktop client's type only. Copy the original display settings,
// local search, comparison and note editing helpers into the web build.
const file = name => ts.createSourceFile(name, read(name), ts.ScriptTarget.Latest, true);
const bridge = file("src/bridge/client.ts");
const app = file("src/App.tsx");
const vars = new Map();
function visit(n) {
  if (ts.isVariableDeclaration(n)) {
    if (ts.isIdentifier(n.name)) vars.set(n.name.text, n);
    else if (ts.isArrayBindingPattern(n.name) && n.initializer?.arguments?.length) {
      const key = n.name.elements[0].getText();
      if (["proxyStatus","mcpStatus","tunStatus"].includes(key)) vars.set(key, n.initializer.arguments[0]);
    }
  }
  ts.forEachChild(n, visit);
}
visit(bridge);
visit(app);
const names = ["localProxyOptions","localNetworkOptions","localLoggerConfig","previewAiClients"];
const values = names.map(name => "const " + vars.get(name).getText() + ";");
const uiDefaults = ["proxyStatus","mcpStatus","tunStatus"].map(key => key + ": " + vars.get(key).getText());
const original = vars.get("backend").initializer.properties;
const local = ["proxyEntryDetail","proxySearchEntryIds","listSystemFonts","comparerDiff",
  "listOrganizerCollections","addOrganizer","updateOrganizer","deleteOrganizer",
  "createOrganizerCollection","deleteOrganizerCollection","setOrganizerItemCollection"];
const methods = local.map(key => {
  const member = original.find(n => ts.isMethodDeclaration(n) && n.name.getText() === key);
  const code = member.getText();
  const guard = member.body.statements[0];
  if (!ts.isIfStatement(guard) || guard.expression.getText() !== "isTauri()") throw new Error(key);
  return code.replace(guard.getText(), "").replaceAll("DEMO_ENTRIES", "previewData.entries");
});
write("src/bridge/defaults.ts", [
  'import type { ProxyOptionsDto, NetworkOptionsDto, LoggerConfigDto, AiClientDto, HttpEntryDetailDto, SystemFontsDto, DiffBlockDto, OrganizerItemDto } from "./types";',
  'import type { PreviewProjects } from "./previewProjects";',
  ...values,
  'let localOrganizerCollections: string[] = ["Inbox", "Example"];',
  'export const defaults = {', names.join(",") + ",", uiDefaults.join(",") + ",",
  'localMethods(previewData: PreviewProjects["data"]) { return {',
  methods.join(",\n"), '}; }};'
].join("\n"));
write("src/bridge/desktopContract.ts", bridge.text);
for (const name of ["client.ts", "fixtures.ts"]) cpSync(join(src, name), join(stage, "src/bridge", name));
write("src/bridge/runtime.ts", [
  "export function isTauri() { return false; }",
  'export async function tauriInvoke<T>(..._args: unknown[]): Promise<T> { throw new Error("Desktop only"); }',
].join("\n"));
patch("src/App.tsx", "  const persistence = useProjectPersistence({", [
  "  React.useEffect(() => {",
  "    let mounted = true;",
  "    void backend.projectStartTemporary(true).then(result => { if (mounted) handleProjectOpened(result); });",
  "    return () => { mounted = false; };",
  "  }, []);",
  "  const persistence = useProjectPersistence({"
].join("\n"));
patch("src/tools/McpView.tsx", 'useState<McpSubTab>("plugins")', 'useState<McpSubTab>("activity")');
// The embedded workbench shares its active view with the landing page toolbar.
patch("src/App.tsx", "  const persistence = useProjectPersistence({", [
  '  React.useEffect(() => {',
  '    if (parent === window || !sessionReady) return;',
  '    const select = (event: MessageEvent) => {',
  '      if (event.source !== parent || event.origin !== location.origin || event.data?.type !== "rs-select") return;',
  '      const tool = event.data.tool;',
  '      if (["proxy","tcp","udp","logger","mcp"].includes(tool)) setActiveTool(tool);',
  '    };',
  '    const close = (event: KeyboardEvent) => {',
  '      if (event.key === "Escape" && !event.defaultPrevented && !document.querySelector(`[role="dialog"],[role="menu"],[role="listbox"]`))',
  '        parent.postMessage({type:"rs-escape"}, location.origin);',
  '    };',
  '    window.addEventListener("message", select);',
  '    window.addEventListener("keydown", close);',
  '    parent.postMessage({type:"rs-ready"}, location.origin);',
  '    return () => { window.removeEventListener("message", select); window.removeEventListener("keydown", close); };',
  '  }, [sessionReady]);',
  '  React.useEffect(() => {',
  '    if (parent !== window && sessionReady) parent.postMessage({type:"rs-view", tool: activeTool}, location.origin);',
  '  }, [activeTool, sessionReady]);',
  '  const persistence = useProjectPersistence({'
].join("\n"));
// Pick the empty desktop tab templates instead of the legacy browser presets.
patch("src/App.tsx", /native\s*\?\s*\[/g, "true ? [");
// Start with the desktop sidebar folded on phones. Its own toggle still works.
patch("src/components/workbench/WorkbenchShell.tsx",
  "const [collapsed, setCollapsed] = React.useState(false);",
  'const [collapsed, setCollapsed] = React.useState(() => parent !== window && new URLSearchParams(location.search).has("compact"));');
patch("src/components/workbench/WorkbenchShell.tsx", "              {onSaveProject && (", [
  '              <DropdownMenuItem asChild className="text-xs">',
  '                <a target="_top" href={locale === "ko" ? "../" : "../?lang=en"}>{locale === "ko" ? "홈페이지" : "Homepage"}</a>',
  '              </DropdownMenuItem>',
  '              <DropdownMenuItem asChild className="text-xs">',
  '                <a href="../preview-source/README.txt" target="_blank" rel="noopener">{locale === "ko" ? "소스 코드" : "Source code"}</a>',
  '              </DropdownMenuItem>',
  '              <DropdownMenuSeparator />',
  '              {onSaveProject && ('
].join("\n"));
for (const [lang, label] of [["ko","샘플 데이터"],["en","Sample data"]]) {
  patch("src/lib/i18n/"+lang+".ts", /"project\.modeTemporary": "[^"]+"/, '"project.modeTemporary": "' + label + '"');
}
patch("src/bridge/previewProjects.ts", /openbank-api-audit|staging-auth-review/g,
  name => name === "openbank-api-audit" ? "Example" : "Workspace");
patch("index.html", 'width=device-width, initial-scale=1.0', 'width=1120');
patch("index.html", '<head>', [
  '<head>',
  '    <meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'self\'; style-src \'self\' \'unsafe-inline\'; img-src \'self\' data: blob:; font-src \'self\'; connect-src \'none\'; form-action \'none\'; base-uri \'none\'; frame-src \'self\' blob:">',
  '    <link rel="license" href="https://github.com/BobongKu/rust-suite/blob/main/LICENSE">',
  '    <link rel="alternate" type="text/plain" title="Source" href="../preview-source/README.txt">'
].join("\n"));
write("src/index.css", read("src/index.css") + "\nhtml {min-width: 1040px; min-height: 620px; overflow: auto;}\n"+readFileSync(join(src,"embedded.css"),"utf8"));
write("tsconfig.json", JSON.stringify({...JSON.parse(read("tsconfig.json")), include: ["src"]}));
symlinkSync(modules, join(stage,"node_modules"), "junction");
try {
  const run = (...args) => execFileSync(process.execPath, args, {cwd: stage, stdio:"inherit"});
  run(join(modules,"typescript/bin/tsc"), "--noEmit");
  run(join(modules,"vite/bin/vite.js"), "build", "--base", "./");
  console.log("Preview output:", join(stage, "dist"));
} finally {
  unlinkSync(join(stage, "node_modules"));
}
