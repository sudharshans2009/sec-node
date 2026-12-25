/**
 * Browser SEC dependency discovery and Blob-facade graph construction.
 * @module sec-browser/module-graph
 */

import {
  inspectModule,
  rewriteModuleSource,
} from "../sec-common/module-linker.js";
import { createModuleFacadeSource } from "../sec-common/module-facade.js";
import { canonicalSecJson } from "../sec-common/canonical.js";

/**
 * Parses and validates a decrypted SEC bundle.
 * @param {string} source Decrypted artifact source.
 * @param {object} artifact Signed bundle artifact.
 * @param {string} username Active SEC identity.
 * @param {URL} artifactUrl URL of the bundle file.
 * @returns {{ entryUrl: string, modules: Map<string, object> }|undefined}
 * @throws {Error} If the bundle is malformed or omits the active user.
 */
function parseSecBundle(source, artifact, username, artifactUrl) {
  let bundle;
  try {
    bundle = JSON.parse(source);
  } catch {
    return undefined;
  }
  if (!bundle || typeof bundle !== "object" || bundle.format !== "SEC-BUNDLE") {
    return undefined;
  }
  if (
    bundle.version !== "1.0" ||
    typeof bundle.entry !== "string" ||
    !bundle.modules ||
    typeof bundle.modules !== "object" ||
    Array.isArray(bundle.modules)
  ) {
    throw new Error("SEC_BUNDLE_INVALID");
  }

  const modules = new Map();
  const baseUrl = new URL(".", artifactUrl);
  for (const [modulePath, module] of Object.entries(bundle.modules)) {
    if (
      !modulePath ||
      modulePath.includes("\\") ||
      modulePath.startsWith("/") ||
      modulePath
        .split("/")
        .some((part) => !part || part === "." || part === "..") ||
      !modulePath.endsWith(".js") ||
      !module ||
      typeof module !== "object" ||
      typeof module.source !== "string" ||
      !Array.isArray(module.exports) ||
      module.exports.some((name) => typeof name !== "string" || !name) ||
      module.policy?.version !== "2.0" ||
      typeof module.policy.name !== "string" ||
      !module.policy.name ||
      !module.policy.users ||
      typeof module.policy.users !== "object" ||
      Array.isArray(module.policy.users) ||
      Object.values(module.policy.users).some(
        (permissions) =>
          !Array.isArray(permissions) ||
          permissions.some(
            (permission) => typeof permission !== "string" || !permission,
          ),
      )
    ) {
      throw new Error("SEC_BUNDLE_INVALID");
    }
    if (!Object.hasOwn(module.policy.users, username)) {
      throw new Error("SEC user not found");
    }
    const moduleUrl = new URL(modulePath, baseUrl).href;
    modules.set(moduleUrl, { ...module, path: modulePath, url: moduleUrl });
  }

  const entry = modules.get(new URL(bundle.entry, baseUrl).href);
  if (
    !entry ||
    canonicalSecJson(entry.exports) !== canonicalSecJson(artifact.exports) ||
    canonicalSecJson(entry.policy) !== canonicalSecJson(artifact.policy)
  ) {
    throw new Error("SEC_BUNDLE_INVALID");
  }
  return { entryUrl: entry.url, modules };
}

/**
 * Discovers a browser-compatible SEC dependency graph and creates its facades.
 * @param {{ artifact: object, artifactUrl: URL, source: string }} root Loaded root module.
 * @param {{
 *   fetchSecArtifact: (url: URL, allowMissing?: boolean) => Promise<object|null>,
 *   username: string,
 *   createModuleUrl: (source: string) => string
 * }} options Graph fetch, identity, and Blob URL callbacks.
 * @returns {Promise<string>} Root facade module URL.
 */
export async function buildSecModuleGraph(
  root,
  { fetchSecArtifact, username, createModuleUrl },
) {
  const records = new Map();
  const bundle = parseSecBundle(
    root.source,
    root.artifact,
    username,
    root.artifactUrl,
  );
  const bundleArtifact = root.artifact;
  const bundleModules = bundle?.modules || new Map();
  if (bundle) {
    const entry = bundleModules.get(bundle.entryUrl);
    root = {
      ...root,
      artifact: {
        ...root.artifact,
        metadata: { ...root.artifact.metadata, source: entry.path },
        exports: entry.exports,
        policy: entry.policy,
      },
      source: entry.source,
      logicalUrl: entry.url,
      bundlePath: entry.url,
    };
  }

  /**
   * Resolves the original source URL associated with an artifact.
   * @param {{ artifact: object, artifactUrl: URL }} moduleData Loaded artifact data.
   * @returns {string} Logical source URL.
   */
  const logicalSourceUrl = ({ artifact, artifactUrl }) => {
    const sourceName = artifact.metadata.source.split(/[\\/]/).at(-1);
    return new URL(sourceName, artifactUrl).href;
  };

  /**
   * Recursively fetches and records secure dependencies.
   * @param {URL} artifactUrl Artifact URL to visit.
   * @param {object} [loaded] Already fetched artifact data.
   * @returns {Promise<object>} Graph record for this module.
   */
  const discover = async (artifactUrl, loaded) => {
    const key = loaded?.bundlePath || artifactUrl.href;
    const cached = records.get(key);
    if (cached) return cached;
    const moduleData = loaded || (await fetchSecArtifact(artifactUrl));
    const record = {
      ...moduleData,
      logicalUrl: moduleData.logicalUrl || logicalSourceUrl(moduleData),
      moduleInfo: inspectModule(moduleData.source),
      resolvedSpecifiers: new Map(),
    };
    records.set(key, record);

    const dependencies = [
      ...record.moduleInfo.imports,
      ...record.moduleInfo.dynamicImports,
    ];
    for (const { specifier } of dependencies) {
      if (specifier.startsWith("node:")) {
        throw new Error(
          `Node built-in module is unavailable in browsers: ${specifier}`,
        );
      }
      if (!specifier.startsWith(".") && !specifier.startsWith("/")) continue;
      const targetUrl = new URL(specifier, record.logicalUrl);
      if (bundle) {
        if (targetUrl.pathname.endsWith(".sec.bin")) {
          throw new Error("SEC_BUNDLE_EXTERNAL_SEC_IMPORT_UNSUPPORTED");
        }
        const embeddedModule = bundleModules.get(targetUrl.href);
        if (embeddedModule) {
          const dependency = await discover(targetUrl, {
            artifact: {
              ...bundleArtifact,
              metadata: {
                ...bundleArtifact.metadata,
                source: embeddedModule.path,
              },
              exports: embeddedModule.exports,
              policy: embeddedModule.policy,
            },
            artifactUrl: targetUrl,
            source: embeddedModule.source,
            logicalUrl: embeddedModule.url,
            bundlePath: embeddedModule.url,
          });
          record.resolvedSpecifiers.set(specifier, dependency);
        } else if (targetUrl.pathname.endsWith(".js")) {
          throw new Error(`SEC_BUNDLE_DEPENDENCY_NOT_FOUND: ${specifier}`);
        } else {
          record.resolvedSpecifiers.set(specifier, targetUrl.href);
        }
        continue;
      }
      if (targetUrl.pathname.endsWith(".sec.bin")) {
        const dependency = await discover(targetUrl);
        record.resolvedSpecifiers.set(specifier, dependency);
      } else if (targetUrl.pathname.endsWith(".js")) {
        const secureUrl = new URL(targetUrl.href);
        secureUrl.pathname = `${secureUrl.pathname.slice(0, -3)}.sec.bin`;
        const existing = records.get(secureUrl.href);
        if (existing) {
          record.resolvedSpecifiers.set(specifier, existing);
          continue;
        }
        const secureArtifact = await fetchSecArtifact(secureUrl, true);
        if (secureArtifact) {
          const dependency = await discover(secureUrl, secureArtifact);
          record.resolvedSpecifiers.set(specifier, dependency);
        } else {
          record.resolvedSpecifiers.set(specifier, targetUrl.href);
        }
      } else {
        record.resolvedSpecifiers.set(specifier, targetUrl.href);
      }
    }
    return record;
  };

  const rootRecord = await discover(root.artifactUrl, root);
  const graphRecords = [];
  const states = new Map();
  /**
   * Produces dependency-first order and rejects cycles unsupported by browsers.
   * @param {object} record Graph record to traverse.
   * @returns {void}
   * @throws {Error} If the graph contains a cycle.
   */
  const orderGraph = (record) => {
    const state = states.get(record);
    if (state === 1) throw new Error("SEC_BROWSER_CIRCULAR_IMPORT_UNSUPPORTED");
    if (state === 2) return;
    states.set(record, 1);
    for (const dependency of record.resolvedSpecifiers.values()) {
      if (typeof dependency === "object") orderGraph(dependency);
    }
    states.set(record, 2);
    graphRecords.push(record);
  };
  orderGraph(rootRecord);

  for (const record of graphRecords) {
    const rewritten = rewriteModuleSource(record.source, record.moduleInfo, {
      logicalUrl: record.logicalUrl,
      /**
       * Resolves an import to its dependency facade or original URL.
       * @param {string} specifier Original import specifier.
       * @returns {string} URL to place in rewritten source.
       */
      resolveSpecifier(specifier) {
        const resolved = record.resolvedSpecifiers.get(specifier);
        return typeof resolved === "object"
          ? resolved.facadeUrl
          : resolved || specifier;
      },
    });
    record.sourceUrl = createModuleUrl(rewritten);
    const facadeSource = createModuleFacadeSource(
      record.sourceUrl,
      record.moduleInfo,
      record.artifact.policy.users[username],
    );
    record.facadeUrl = createModuleUrl(facadeSource);
  }

  return rootRecord.facadeUrl;
}
