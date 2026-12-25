/**
 * ESM parsing, import rewriting, and logical URL rebasing utilities.
 * @module sec-common/module-linker
 */

import { parse } from "acorn";

/**
 * @typedef {{ start: number, end: number, specifier: string }} ModuleSpecifier
 * @typedef {{
 *   ast: object,
 *   imports: ModuleSpecifier[],
 *   dynamicImports: ModuleSpecifier[],
 *   namedExports: string[],
 *   hasDefaultExport: boolean
 * }} ModuleInfo
 */

/**
 * Adds all binding names declared by an identifier, assignment, rest, object, or array pattern.
 * @param {object} pattern Acorn binding-pattern node.
 * @param {string[]} names Destination array for binding names.
 * @returns {void}
 */
export function addPatternNames(pattern, names) {
  if (!pattern) return;
  if (pattern.type === "Identifier") {
    names.push(pattern.name);
  } else if (pattern.type === "AssignmentPattern") {
    addPatternNames(pattern.left, names);
  } else if (pattern.type === "RestElement") {
    addPatternNames(pattern.argument, names);
  } else if (pattern.type === "ObjectPattern") {
    for (const property of pattern.properties) {
      if (property.type === "RestElement") {
        addPatternNames(property.argument, names);
      } else {
        addPatternNames(property.value, names);
      }
    }
  } else if (pattern.type === "ArrayPattern") {
    for (const element of pattern.elements) {
      if (element) addPatternNames(element, names);
    }
  }
}

/**
 * Parses an ESM module and collects its imports, exports, and literal dynamic imports.
 * @param {string} source JavaScript module source.
 * @returns {ModuleInfo} Parsed module metadata used by the SEC linkers.
 */
export function inspectModule(source) {
  const ast = parse(source, {
    ecmaVersion: "latest",
    sourceType: "module",
  });
  const imports = [];
  const dynamicImports = [];
  const namedExports = new Set();
  let hasDefaultExport = false;

  for (const statement of ast.body) {
    if (
      statement.type === "ImportDeclaration" ||
      statement.type === "ExportAllDeclaration" ||
      (statement.type === "ExportNamedDeclaration" && statement.source)
    ) {
      imports.push({
        start: statement.source.start,
        end: statement.source.end,
        specifier: statement.source.value,
      });
    }
    if (statement.type === "ExportNamedDeclaration") {
      const declaration = statement.declaration;
      if (
        declaration?.type === "FunctionDeclaration" ||
        declaration?.type === "ClassDeclaration"
      ) {
        if (declaration.id) namedExports.add(declaration.id.name);
      } else if (declaration?.type === "VariableDeclaration") {
        for (const item of declaration.declarations) {
          const names = [];
          addPatternNames(item.id, names);
          for (const name of names) namedExports.add(name);
        }
      }
      for (const specifier of statement.specifiers) {
        const name = specifier.exported.name ?? specifier.exported.value;
        namedExports.add(name);
        if (name === "default") hasDefaultExport = true;
      }
    } else if (statement.type === "ExportDefaultDeclaration") {
      hasDefaultExport = true;
    }
  }

  const visited = new Set();
  /** @param {object} node AST node to inspect. */
  const collectDynamicImports = (node) => {
    if (!node || typeof node !== "object" || visited.has(node)) return;
    visited.add(node);
    if (
      node.type === "ImportExpression" &&
      node.source.type === "Literal" &&
      typeof node.source.value === "string"
    ) {
      dynamicImports.push({
        start: node.source.start,
        end: node.source.end,
        specifier: node.source.value,
      });
    }
    for (const value of Object.values(node)) {
      if (Array.isArray(value)) {
        for (const child of value) collectDynamicImports(child);
      } else if (value && typeof value === "object") {
        collectDynamicImports(value);
      }
    }
  };
  collectDynamicImports(ast);

  return {
    ast,
    imports,
    dynamicImports,
    namedExports: [...namedExports],
    hasDefaultExport,
  };
}

/**
 * Rewrites import specifiers and `import.meta.url` in ESM source.
 * @param {string} source Original module source.
 * @param {ModuleInfo} moduleInfo Result from {@link inspectModule}.
 * @param {{ resolveSpecifier?: (specifier: string, dynamic: boolean) => string, logicalUrl?: string }} [options]
 * @returns {string} Rewritten module source.
 */
export function rewriteModuleSource(
  source,
  moduleInfo,
  { resolveSpecifier = (specifier) => specifier, logicalUrl } = {},
) {
  const replacements = [
    ...moduleInfo.imports.map(({ start, end, specifier }) => ({
      start,
      end,
      value: JSON.stringify(resolveSpecifier(specifier, false)),
    })),
    ...moduleInfo.dynamicImports.map(({ start, end, specifier }) => ({
      start,
      end,
      value: JSON.stringify(resolveSpecifier(specifier, true)),
    })),
  ];
  if (logicalUrl !== undefined) {
    const visited = new Set();
    /** @param {object} node AST node to inspect. */
    const visit = (node) => {
      if (!node || typeof node !== "object" || visited.has(node)) return;
      visited.add(node);
      if (
        node.type === "MemberExpression" &&
        node.object?.type === "MetaProperty" &&
        node.object.meta.name === "import" &&
        node.object.property.name === "meta" &&
        ((node.computed &&
          node.property.type === "Literal" &&
          node.property.value === "url") ||
          (!node.computed && node.property.name === "url"))
      ) {
        replacements.push({
          start: node.start,
          end: node.end,
          value: JSON.stringify(logicalUrl),
        });
        return;
      }
      for (const value of Object.values(node)) {
        if (Array.isArray(value)) {
          for (const child of value) visit(child);
        } else if (value && typeof value === "object") {
          visit(value);
        }
      }
    };
    visit(moduleInfo.ast);
  }
  replacements.sort((left, right) => right.start - left.start);

  let rewritten = source;
  for (const replacement of replacements) {
    rewritten = `${rewritten.slice(0, replacement.start)}${replacement.value}${rewritten.slice(replacement.end)}`;
  }
  return rewritten;
}
