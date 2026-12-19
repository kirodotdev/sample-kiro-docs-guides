/**
 * Whether this module is the one node was asked to run.
 *
 * Importable CLI scripts dispatch only when Node runs them directly.
 * Convert the script argument to a file URL to compare it with import.meta.url.
 *
 * Usage: `if (isMainModule(import.meta.url)) { ... }`
 */
import { pathToFileURL } from 'node:url';

export function isMainModule(moduleUrl) {
  return Boolean(process.argv[1]) && pathToFileURL(process.argv[1]).href === moduleUrl;
}
