/**
 * Browser SEC dependency discovery and Blob-facade graph construction.
 * @module sec-browser/module-graph
 */

import {
  inspectModule,
  rewriteModuleSource,
} from "../sec-common/module-linker.js";
import { createModuleFacadeSource } from "../sec-common/module-facade.js";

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
    const key = artifactUrl.href;
    const cached = records.get(key);
    if (cached) return cached;
    const moduleData = loaded || (await fetchSecArtifact(artifactUrl));
    const record = {
      ...moduleData,
      logicalUrl: logicalSourceUrl(moduleData),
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
