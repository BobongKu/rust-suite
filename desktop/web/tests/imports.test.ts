import path from "node:path";
import ts from "typescript";
import { expect, it } from "vitest";

// Type-only references and import() do not run during module initialization.
function staticModule(node: ts.Statement): string | undefined {
  if (!ts.isImportDeclaration(node) && !ts.isExportDeclaration(node)) return;
  if (!node.moduleSpecifier || !ts.isStringLiteral(node.moduleSpecifier)) return;

  if (ts.isImportDeclaration(node)) {
    const clause = node.importClause;
    if (clause?.isTypeOnly) return;
    const bindings = clause?.namedBindings;
    if (bindings && ts.isNamedImports(bindings) && !clause?.name &&
        bindings.elements.length && bindings.elements.every(item => item.isTypeOnly)) return;
  } else {
    if (node.isTypeOnly) return;
    const bindings = node.exportClause;
    if (bindings && ts.isNamedExports(bindings) && bindings.elements.length &&
        bindings.elements.every(item => item.isTypeOnly)) return;
  }
  return node.moduleSpecifier.text;
}

it("loads desktop modules without circular static imports", () => {
  const root = process.cwd();
  const source = path.join(root, "src");
  const { config } = ts.readConfigFile(path.join(root, "tsconfig.json"), ts.sys.readFile);
  const { options } = ts.parseJsonConfigFileContent(config, ts.sys, root);
  const files = new Set(ts.sys.readDirectory(source, [".ts", ".tsx"]).map(file => path.normalize(file)));
  const checked = new Set<string>();
  const stack: string[] = [];

  function visit(file: string) {
    if (checked.has(file)) return;
    const start = stack.indexOf(file);
    if (start >= 0) {
      const chain = [...stack.slice(start), file].map(id => path.relative(source, id));
      throw new Error(chain.join(" → "));
    }
    stack.push(file);
    const ast = ts.createSourceFile(file, ts.sys.readFile(file)!, ts.ScriptTarget.Latest);
    for (const statement of ast.statements) {
      const specifier = staticModule(statement);
      if (!specifier || !(specifier.startsWith(".") || specifier.startsWith("@/"))) continue;
      const target = ts.resolveModuleName(specifier, file, options, ts.sys).resolvedModule;
      if (target) {
        const id = path.normalize(target.resolvedFileName);
        if (files.has(id)) visit(id);
      }
    }
    stack.pop();
    checked.add(file);
  }

  expect(files.has(path.join(source, "App.tsx"))).toBe(true);
  for (const file of files) visit(file);
});
