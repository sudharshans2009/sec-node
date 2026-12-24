/**
 * Static SEC sidecar parsing and source-export analysis.
 * @module sec-compiler/policy
 */

import { parse } from "acorn";

/**
 * Evaluates the restricted literal subset accepted in SEC policy objects.
 * @param {object} node Acorn AST node.
 * @returns {unknown} The corresponding JavaScript literal value.
 * @throws {Error} If the node contains an executable or unsupported expression.
 */
function staticValue(node) {
  if (node.type === "Literal") return node.value;
  if (node.type === "ArrayExpression") {
    return node.elements.map((element) => {
      if (!element) throw new Error("SEC policy arrays cannot contain holes");
      return staticValue(element);
    });
  }
  if (node.type === "ObjectExpression") {
    const result = Object.create(null);
    for (const property of node.properties) {
      if (
        property.type !== "Property" ||
        property.computed ||
        property.method
      ) {
        throw new Error(
          "SEC policy must contain only static object properties",
        );
      }
      const key = property.key.name ?? property.key.value;
      if (typeof key !== "string")
        throw new Error("SEC policy keys must be strings");
      result[key] = staticValue(property.value);
    }
    return result;
  }
  if (
    node.type === "UnaryExpression" &&
    node.operator === "-" &&
    node.argument.type === "Literal" &&
    typeof node.argument.value === "number"
  ) {
    return -node.argument.value;
  }
  throw new Error(
    "SEC policy values must be static literals, arrays, or objects",
  );
}

/**
 * Parses a sidecar's single static default-exported policy object.
 * @param {string} source Sidecar source code.
 * @returns {{ version: "2.0", name: string, resourceVersion?: string, users: Record<string, { permissions: string[] }> }} Parsed policy.
 * @throws {Error} If the sidecar is executable or violates the policy schema.
 */
export function parseSecPolicy(source) {
  const ast = parse(source, {
    ecmaVersion: "latest",
    sourceType: "module",
  });
  const declaration = ast.body[0];
  if (
    ast.body.length !== 1 ||
    !declaration ||
    declaration.type !== "ExportDefaultDeclaration" ||
    declaration.declaration.type !== "ObjectExpression"
  ) {
    throw new Error("SEC sidecar must default-export a static object");
  }

  const policy = staticValue(declaration.declaration);
  if (
    policy.version !== "2.0" ||
    typeof policy.name !== "string" ||
    !policy.name ||
    !policy.users ||
    typeof policy.users !== "object"
  ) {
    throw new Error("SEC sidecar requires version 2.0, a name, and users");
  }
  const users = Object.entries(policy.users);
  if (!users.length)
    throw new Error("SEC sidecar must declare at least one user");
  for (const [username, user] of users) {
    if (
      !Array.isArray(user.permissions) ||
      user.permissions.length === 0 ||
      user.permissions.some(
        (permission) => typeof permission !== "string" || !permission,
      )
    ) {
      throw new Error(`SEC sidecar requires permissions for user ${username}`);
    }
  }
  return policy;
}

/**
 * Appends local binding names from an ESM binding pattern.
 * @param {object} pattern Acorn binding-pattern node.
 * @param {string[]} names Destination array for binding names.
 * @returns {void}
 */
function addPatternNames(pattern, names) {
  if (pattern.type === "Identifier") {
    names.push(pattern.name);
    return;
  }
  if (pattern.type === "ObjectPattern") {
    for (const property of pattern.properties) {
      addPatternNames(property.value, names);
    }
    return;
  }
  if (pattern.type === "ArrayPattern") {
    for (const element of pattern.elements) {
      if (element) addPatternNames(element, names);
    }
  }
}

/**
 * Extracts static property names from an object literal export.
 * @param {object|null|undefined} node Acorn expression node.
 * @returns {string[]} Non-computed property names.
 */
function objectExportNames(node) {
  if (!node || node.type !== "ObjectExpression") return [];
  return node.properties
    .filter((property) => property.type === "Property" && !property.computed)
    .map((property) => property.key.name ?? property.key.value)
    .filter((name) => typeof name === "string");
}

/**
 * Discovers operation names exposed by a normal ESM source module.
 * @param {string} source JavaScript module source.
 * @returns {string[]} Named exports and recognized default-object properties.
 */
export function analyzeSecExports(source) {
  const ast = parse(source, {
    ecmaVersion: "latest",
    sourceType: "module",
  });
  const names = new Set();
  for (const statement of ast.body) {
    if (statement.type !== "ExportNamedDeclaration") continue;
    if (
      statement.declaration?.type === "FunctionDeclaration" ||
      statement.declaration?.type === "ClassDeclaration"
    ) {
      if (statement.declaration.id) names.add(statement.declaration.id.name);
    } else if (statement.declaration?.type === "VariableDeclaration") {
      for (const declaration of statement.declaration.declarations) {
        addPatternNames(declaration.id, []);
        const bindings = [];
        addPatternNames(declaration.id, bindings);
        for (const binding of bindings) names.add(binding);
      }
    }
    for (const specifier of statement.specifiers || []) {
      const exported = specifier.exported.name ?? specifier.exported.value;
      names.add(exported);
    }
  }

  const defaultExport = ast.body.find(
    (node) => node.type === "ExportDefaultDeclaration",
  );
  if (defaultExport) {
    const declaration = defaultExport.declaration;
    const defaultNames = objectExportNames(declaration);
    if (defaultNames.length) {
      for (const name of defaultNames) names.add(name);
    } else if (declaration.type === "Identifier") {
      const variable = ast.body.find(
        (node) =>
          node.type === "VariableDeclaration" &&
          node.declarations.some(
            (item) =>
              item.id.type === "Identifier" &&
              item.id.name === declaration.name,
          ),
      );
      const value = variable?.declarations.find(
        (item) => item.id.name === declaration.name,
      )?.init;
      for (const name of objectExportNames(value)) names.add(name);
    } else if (declaration.type === "FunctionDeclaration" && declaration.id) {
      names.add(declaration.id.name);
    } else {
      names.add("default");
    }
  }
  return [...names];
}

/**
 * Rejects user permissions that do not correspond to module exports.
 * @param {{ users: Record<string, { permissions: string[] }> }} policy Parsed SEC policy.
 * @param {string[]} exports Discovered module exports.
 * @returns {void}
 * @throws {Error} If any permission refers to an unknown operation.
 */
export function validateSecPolicy(policy, exports) {
  const available = new Set(exports);
  for (const [username, user] of Object.entries(policy.users)) {
    for (const permission of user.permissions) {
      if (
        permission !== "*" &&
        !available.has(permission) &&
        ![...available].some((name) => name.startsWith(`${permission}.`))
      ) {
        throw new Error(
          `Unknown SEC export permission ${permission} for user ${username}`,
        );
      }
    }
  }
}
