import { parse } from "acorn";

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
      if (property.type !== "Property" || property.computed || property.method) {
        throw new Error("SEC policy must contain only static object properties");
      }
      const key = property.key.name ?? property.key.value;
      if (typeof key !== "string") throw new Error("SEC policy keys must be strings");
      result[key] = staticValue(property.value);
    }
    return result;
  }
  if (node.type === "UnaryExpression" && node.operator === "-" &&
      node.argument.type === "Literal" && typeof node.argument.value === "number") {
    return -node.argument.value;
  }
  throw new Error("SEC policy values must be static literals, arrays, or objects");
}

export function parseSecPolicy(source) {
  const ast = parse(source, {
    ecmaVersion: "latest",
    sourceType: "module",
  });
  const declaration = ast.body[0];
  if (ast.body.length !== 1 || !declaration || declaration.type !== "ExportDefaultDeclaration" ||
      declaration.declaration.type !== "ObjectExpression") {
    throw new Error("SEC sidecar must default-export a static object");
  }

  const policy = staticValue(declaration.declaration);
  if (policy.version !== "2.0" || typeof policy.name !== "string" ||
      !policy.name || !policy.users || typeof policy.users !== "object") {
    throw new Error("SEC sidecar requires version 2.0, a name, and users");
  }
  const users = Object.entries(policy.users);
  if (!users.length) throw new Error("SEC sidecar must declare at least one user");
  for (const [username, user] of users) {
    if (!Array.isArray(user.permissions) || user.permissions.length === 0 ||
        user.permissions.some((permission) => typeof permission !== "string" || !permission)) {
      throw new Error(`SEC sidecar requires permissions for user ${username}`);
    }
  }
  return policy;
}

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

function objectExportNames(node) {
  if (!node || node.type !== "ObjectExpression") return [];
  return node.properties
    .filter((property) => property.type === "Property" && !property.computed)
    .map((property) => property.key.name ?? property.key.value)
    .filter((name) => typeof name === "string");
}

export function analyzeSecExports(source) {
  const ast = parse(source, {
    ecmaVersion: "latest",
    sourceType: "module",
  });
  const names = new Set();
  for (const statement of ast.body) {
    if (statement.type !== "ExportNamedDeclaration") continue;
    if (statement.declaration?.type === "FunctionDeclaration" ||
        statement.declaration?.type === "ClassDeclaration") {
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

  const defaultExport = ast.body.find((node) => node.type === "ExportDefaultDeclaration");
  if (defaultExport) {
    const declaration = defaultExport.declaration;
    const defaultNames = objectExportNames(declaration);
    if (defaultNames.length) {
      for (const name of defaultNames) names.add(name);
    } else if (declaration.type === "Identifier") {
      const variable = ast.body.find((node) =>
        node.type === "VariableDeclaration" &&
        node.declarations.some((item) => item.id.type === "Identifier" &&
          item.id.name === declaration.name),
      );
      const value = variable?.declarations.find((item) => item.id.name === declaration.name)?.init;
      for (const name of objectExportNames(value)) names.add(name);
    } else if (declaration.type === "FunctionDeclaration" && declaration.id) {
      names.add(declaration.id.name);
    } else {
      names.add("default");
    }
  }
  return [...names];
}

export function validateSecPolicy(policy, exports) {
  const available = new Set(exports);
  for (const [username, user] of Object.entries(policy.users)) {
    for (const permission of user.permissions) {
      if (permission !== "*" && !available.has(permission) &&
          ![...available].some((name) => name.startsWith(`${permission}.`))) {
        throw new Error(`Unknown SEC export permission ${permission} for user ${username}`);
      }
    }
  }
}
