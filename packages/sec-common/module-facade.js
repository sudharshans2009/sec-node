/**
 * SEC permission-enforcing ESM facade source generator.
 * @module sec-common/module-facade
 */

/**
 * Generates an ESM facade that checks operation permissions before calls.
 * @param {string} actualModuleUrl URL of the underlying module.
 * @param {{ namedExports: string[], hasDefaultExport: boolean }} moduleInfo Parsed module exports.
 * @param {string[]} permissions User permissions for this artifact.
 * @returns {string} JavaScript source for the permission-enforcing facade.
 */
export function createModuleFacadeSource(
  actualModuleUrl,
  moduleInfo,
  permissions,
) {
  const safePermissions = Array.isArray(permissions) ? permissions : [];
  const declarations = [
    `import * as __secActual from ${JSON.stringify(actualModuleUrl)};`,
    `const __secPermissions = ${JSON.stringify(safePermissions)};`,
    `const __secCheck = (name) => { if (!__secPermissions.includes("*") && !__secPermissions.includes(name)) throw new Error("SEC_PERMISSION_DENIED"); };`,
    `const __secWrap = (name, value) => typeof value !== "function" ? value : new Proxy(value, { apply(target, thisArg, args) { __secCheck(name); return Reflect.apply(target, thisArg, args); }, construct(target, args, newTarget) { __secCheck(name); return Reflect.construct(target, args, newTarget); } });`,
  ];

  if (moduleInfo.hasDefaultExport) {
    declarations.push(
      `const __secDefaultValue = __secActual.default;`,
      `const __secDefault = typeof __secDefaultValue === "function" ? __secWrap("default", __secDefaultValue) : __secDefaultValue && typeof __secDefaultValue === "object" ? new Proxy(__secDefaultValue, { get(target, property, receiver) { const value = Reflect.get(target, property, receiver); return typeof property === "string" ? __secWrap(property, value) : value; } }) : __secDefaultValue;`,
      `export default __secDefault;`,
    );
  }

  moduleInfo.namedExports
    .filter((name) => name !== "default")
    .forEach((name, index) => {
      const local = `__secExport${index}`;
      declarations.push(
        `const ${local} = __secWrap(${JSON.stringify(name)}, __secActual[${JSON.stringify(name)}]);`,
        `export { ${local} as ${JSON.stringify(name)} };`,
      );
    });

  return declarations.join("\n");
}
