#!/usr/bin/env node
/**
 * Sets up, or tears down, an Okta org for end-to-end testing of MCP Enterprise-Managed
 * Authorization (EMA) with the Atlassian and AWS MCP servers. The steps it automates, and the
 * ones left to do by hand, are in the Kiro guide "Set up organization sign-in for MCP servers
 * with Okta": https://kiro.dev/docs/guides/organization-sign-in-okta/
 *
 * It creates, or finds and reuses (apps by label, the user by login, the agent by its link to
 * the Kiro app, and connections by resource app):
 *   - "<prefix>": the native OIDC app Kiro signs in to Okta with (PKCE, refresh token, and
 *     Kiro's ten loopback redirect URIs)
 *   - "<prefix> Atlassian MCP" and "<prefix> AWS Sign-In MCP": one resource app per EMA server
 *   - the test user, assigned to all three apps
 *   - the AI agent linked to the Kiro app, which Okta names after the app
 *   - one resource connection per resource app, once XAA is turned on for that app
 *
 * It also deploys scripts/okta-ema-aws-role.yaml with your AWS credentials, after asking, into the
 * account in the config's roleArn: the IAM OIDC provider for the org and the role the AWS
 * resource app names.
 *
 * Turning on XAA under a resource app's Machine Assignments → Callers has no documented API. In a
 * terminal the script prints the values to enter, waits for Enter, and then creates the
 * connections; run without a terminal, it prints them and creates the connections on the next
 * run. Every run changes only what is missing.
 *
 * Before changing anything, it checks each server's resource URL and issuer URL against the
 * server's own metadata, and reports any mismatch.
 *
 * The AI agent and resource connection calls use the Okta for AI Agents API
 * (/workload-principals/api/v1). Okta for AI Agents is generally available, but these API
 * endpoints are labeled Beta in Okta's API reference, so their request shapes may change.
 *
 * Usage:
 *   OKTA_API_TOKEN=... node scripts/okta-ema-test-org.mjs --config okta-ema-test-org.json [--skip-aws] [--yes]
 *   OKTA_API_TOKEN=... node scripts/okta-ema-test-org.mjs --config okta-ema-test-org.json --delete
 *
 *   --skip-aws   do not deploy the AWS stack; the report prints the command instead
 *   --yes        deploy the AWS stack without asking, also when not run in a terminal
 *
 * See scripts/okta-ema-test-org.example.json for the config file. Environment:
 *   OKTA_API_TOKEN              an Okta API token (Security → API → Tokens); never put it in the file
 *   OKTA_TEST_USER_PASSWORD     the password for a test user the script creates; unused when the user exists
 */
import { execFile } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createInterface } from 'node:readline/promises';
import { fileURLToPath } from 'node:url';
import { parseArgs, promisify } from 'node:util';
import { isMainModule } from './main-module.mjs';

/**
 * The loopback ports Kiro's organization sign-in listens on. Kiro uses the first free one, and
 * Okta matches the redirect URI exactly, so the Okta app must list each one.
 */
export const KIRO_REDIRECT_PORTS = [3128, 4649, 6588, 8008, 9091, 49153, 50153, 51153, 52153, 53153];

/** The client ID Kiro presents to an authorization server that accepts its hosted metadata document. */
const KIRO_CLIENT_METADATA_URL = 'https://kiro.dev/oauth/client-metadata.json';

const AGENTS_API = '/workload-principals/api/v1';

/**
 * Atlassian's MCP server. Its authorization server, and so the issuer URL, is the same for every
 * Atlassian site; the site's cloudId goes in the audience instead. The issuer is read from the
 * server's own metadata when the set-up starts (see `withAtlassianIssuer`).
 */
const ATLASSIAN_RESOURCE_URL = 'https://mcp.atlassian.com/v2/mcp';
/** The permissions the AWS role gets: resources and metadata, not their contents. */
const VIEW_ONLY_POLICY_ARN = 'arn:aws:iam::aws:policy/job-function/ViewOnlyAccess';
/** The prefix every issuer read from Atlassian's metadata must start with. */
const ATLASSIAN_ISSUER_PREFIX = 'https://auth.atlassian.com/';

const JWT_BEARER_GRANT = 'urn:ietf:params:oauth:grant-type:jwt-bearer';

/** How long the metadata check waits for each server before reporting it unreachable. */
const METADATA_TIMEOUT_MS = 10_000;

/**
 * The EMA servers the test org connects Kiro to, from the config: for each, the label suffix of its
 * resource app, and the values for that app's XAA settings and for the agent's resource connection.
 */
export function testServers(config) {
  const { atlassian, awsSignIn } = config.servers;
  return [
    {
      key: 'atlassian',
      label: 'Atlassian MCP',
      resourceUrl: ATLASSIAN_RESOURCE_URL,
      issuerUrl: atlassian.issuer,
      audience: atlassian.cloudId,
      clientIdAtResource: KIRO_CLIENT_METADATA_URL,
    },
    {
      key: 'aws-mcp',
      label: 'AWS Sign-In MCP',
      resourceUrl: awsSignIn.resourceUrl,
      issuerUrl: awsSignIn.issuer,
      audience: awsSignIn.roleArn,
      clientIdAtResource: awsSignIn.clientId,
    },
  ];
}

/** The body that creates the native OIDC app Kiro signs in with. */
export function kiroAppBody(label) {
  return {
    name: 'oidc_client',
    label,
    signOnMode: 'OPENID_CONNECT',
    credentials: { oauthClient: { token_endpoint_auth_method: 'none', pkce_required: true } },
    settings: {
      oauthClient: {
        application_type: 'native',
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        redirect_uris: KIRO_REDIRECT_PORTS.map((port) => `http://localhost:${port}/oauth/callback`),
      },
    },
  };
}

/** The body that creates a resource app. No one signs in through it; it holds the server's XAA settings. */
export function resourceAppBody(label, resourceUrl) {
  return {
    name: 'oidc_client',
    label,
    signOnMode: 'OPENID_CONNECT',
    credentials: { oauthClient: { token_endpoint_auth_method: 'client_secret_basic' } },
    settings: {
      oauthClient: {
        application_type: 'web',
        grant_types: ['authorization_code'],
        response_types: ['code'],
        // Required by Okta for a web app, and never used.
        redirect_uris: [resourceUrl],
      },
    },
  };
}

/**
 * The `~/.kiro/settings/mcp.json` that points Kiro at the test org: one server per test server,
 * named by its key, with `oauth.clientId` where Kiro's client ID there is not its hosted metadata
 * document, which Kiro presents by default.
 */
export function kiroMcpJson(config, kiroClientId) {
  const mcpServers = Object.fromEntries(
    testServers(config).map((server) => [
      server.key,
      {
        url: server.resourceUrl,
        oauth: {
          mode: 'enterprise',
          ...(server.clientIdAtResource !== KIRO_CLIENT_METADATA_URL && { clientId: server.clientIdAtResource }),
        },
      },
    ]),
  );
  return { identityProvider: { issuer: config.orgUrl, clientId: kiroClientId, name: 'Okta test' }, mcpServers };
}

/** The `/.well-known/<name>` URL on `url`'s origin, with `url`'s path appended (RFC 8414 and RFC 9728). */
function wellKnownUrl(url, name) {
  const { origin, pathname } = new URL(url);
  return `${origin}/.well-known/${name}${pathname === '/' ? '' : pathname}`;
}

/** The first of `urls` that answers 200 with JSON, or undefined when none does. */
async function fetchFirstJson(urls, fetchFn) {
  for (const url of urls) {
    const response = await fetchFn(url, {
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(METADATA_TIMEOUT_MS),
    });
    if (!response.ok) continue;
    try {
      return { url, body: await response.json() };
    } catch {
      // An HTML error page with a 200; try the next location.
    }
  }
  return undefined;
}

/** The `resource_metadata` URL in the `WWW-Authenticate` header of the MCP server's 401, if any. */
async function resourceMetadataFromChallenge(resourceUrl, fetchFn) {
  const response = await fetchFn(resourceUrl, {
    method: 'POST',
    headers: { Accept: 'application/json, text/event-stream', 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    signal: AbortSignal.timeout(METADATA_TIMEOUT_MS),
  });
  return response.headers.get('www-authenticate')?.match(/resource_metadata="([^"]+)"/)?.[1];
}

/**
 * The authorization server that protects `resourceUrl`: the first entry in `authorization_servers`
 * of the server's protected resource metadata. Throws when the server publishes none.
 */
export async function discoverIssuer(resourceUrl, fetchFn) {
  let resource = await fetchFirstJson([wellKnownUrl(resourceUrl, 'oauth-protected-resource')], fetchFn);
  if (!resource) {
    const challenged = await resourceMetadataFromChallenge(resourceUrl, fetchFn);
    if (challenged) resource = await fetchFirstJson([challenged], fetchFn);
  }
  const issuer = resource?.body?.authorization_servers?.[0];
  if (!issuer) throw new Error(`${resourceUrl} publishes no authorization server in its protected resource metadata`);
  return issuer;
}

/**
 * The config with Atlassian's issuer URL filled in from Atlassian's own metadata. A value already
 * in `servers.atlassian.issuer` is kept, so a config can still pin it.
 */
export async function withAtlassianIssuer(config, fetchFn) {
  const { atlassian } = config.servers;
  if (atlassian.issuer) return config;
  let issuer;
  try {
    issuer = await discoverIssuer(ATLASSIAN_RESOURCE_URL, fetchFn);
  } catch (error) {
    throw new Error(
      `Could not read Atlassian's issuer URL from its metadata: ${error instanceof Error ? error.message : String(error)}\n` +
        'Check your network connection, or set servers.atlassian.issuer in the configuration.',
    );
  }
  if (typeof issuer !== 'string' || !issuer.startsWith(ATLASSIAN_ISSUER_PREFIX)) {
    throw new Error(
      `Atlassian's metadata names the issuer ${issuer}, which does not start with ${ATLASSIAN_ISSUER_PREFIX}.\n` +
        'If Atlassian has moved its authorization server, set servers.atlassian.issuer in the configuration.',
    );
  }
  return { ...config, servers: { ...config.servers, atlassian: { ...atlassian, issuer } } };
}

/**
 * Compares each server's resource URL and issuer URL with what the server itself publishes: the
 * `resource` in its protected resource metadata, and the `issuer` in the metadata of the
 * authorization server it names. Okta compares both as exact strings, so a mismatch fails the
 * ID-JAG request. Also checks that the authorization server lists the jwt-bearer grant, which
 * Kiro uses to exchange the ID-JAG. Returns `{ problems, unreachable }`, each a list of lines:
 * one per mismatch, and one per server that could not be reached, which is kept apart so it can
 * be checked by hand. `fetchFn` is the global `fetch` outside tests.
 */
export async function checkServerMetadata(servers, fetchFn) {
  const problems = [];
  const unreachable = [];
  for (const server of servers) {
    try {
      let resource = await fetchFirstJson([wellKnownUrl(server.resourceUrl, 'oauth-protected-resource')], fetchFn);
      if (!resource) {
        const challenged = await resourceMetadataFromChallenge(server.resourceUrl, fetchFn);
        if (challenged) resource = await fetchFirstJson([challenged], fetchFn);
      }
      if (!resource) {
        problems.push(`${server.label}: ${server.resourceUrl} publishes no protected resource metadata`);
        continue;
      }
      if (resource.body?.resource !== server.resourceUrl) {
        problems.push(
          `${server.label}: Resource URL is ${server.resourceUrl}, but ${resource.url} says "resource": "${resource.body?.resource}"`,
        );
      }
      const authorizationServer = resource.body?.authorization_servers?.[0];
      if (!authorizationServer) {
        problems.push(`${server.label}: ${resource.url} names no authorization server`);
        continue;
      }
      const issuer = await fetchFirstJson(
        [
          wellKnownUrl(authorizationServer, 'oauth-authorization-server'),
          wellKnownUrl(authorizationServer, 'openid-configuration'),
          `${authorizationServer.replace(/\/$/, '')}/.well-known/openid-configuration`,
        ],
        fetchFn,
      );
      if (!issuer) {
        problems.push(`${server.label}: ${authorizationServer} publishes no authorization server metadata`);
        continue;
      }
      if (issuer.body?.issuer !== server.issuerUrl) {
        problems.push(
          `${server.label}: Issuer URL is ${server.issuerUrl}, but ${issuer.url} says "issuer": "${issuer.body?.issuer}"`,
        );
      }
      if (!issuer.body?.grant_types_supported?.includes(JWT_BEARER_GRANT)) {
        problems.push(`${server.label}: ${issuer.url} does not list the ${JWT_BEARER_GRANT} grant`);
      }
    } catch (error) {
      unreachable.push(
        `${server.label} (${server.resourceUrl}): ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }
  return { problems, unreachable };
}

/**
 * A client for one Okta org's APIs, authenticated with an API token. `fetchFn` is the global
 * `fetch` outside tests.
 */
export function oktaClient(orgUrl, apiToken, fetchFn) {
  const request = async (method, path, body, { allow404 = false } = {}) => {
    const response = await fetchFn(new URL(path, orgUrl), {
      method,
      headers: {
        Authorization: `SSWS ${apiToken}`,
        Accept: 'application/json',
        ...(body !== undefined && { 'Content-Type': 'application/json' }),
      },
      ...(body !== undefined && { body: JSON.stringify(body) }),
    });
    if (allow404 && response.status === 404) return { status: 404, body: undefined, headers: response.headers };
    const text = await response.text();
    if (!response.ok) {
      throw Object.assign(new Error(`${method} ${path} answered ${response.status}: ${text.slice(0, 500)}`), {
        status: response.status,
      });
    }
    return { status: response.status, body: text === '' ? undefined : JSON.parse(text), headers: response.headers };
  };
  return { request };
}

/** Waits for an asynchronous AI Agents API operation named by a 202's Location header, and returns it. */
async function awaitOperation(okta, accepted, { sleep, attempts = 30 }) {
  const location = accepted.headers.get('location');
  if (!location) return undefined;
  const path = new URL(location).pathname;
  for (let attempt = 0; attempt < attempts; attempt++) {
    const { body } = await okta.request('GET', path);
    if (body.status === 'COMPLETED') return body;
    if (body.status === 'FAILED')
      throw new Error(`Okta operation ${body.type} failed: ${JSON.stringify(body.errorDetails)}`);
    await sleep(1000);
  }
  throw new Error(`Okta operation at ${path} did not finish`);
}

async function findAppByLabel(okta, label) {
  const { body } = await okta.request('GET', `/api/v1/apps?q=${encodeURIComponent(label)}&limit=200`);
  return body.find((app) => app.label === label);
}

/**
 * The AI agent linked to `app`. Found by the link rather than by name, because Okta names an agent
 * registered for an existing app after the app, whatever name the request gave; and an app can
 * have only one agent.
 */
async function findAgentForApp(okta, app) {
  let path = `${AGENTS_API}/ai-agents?limit=200`;
  while (path) {
    const { body } = await okta.request('GET', path);
    const found = (body?.data ?? []).find((agent) => agent.signOnProvider?.appInstanceId === app.id);
    if (found) return found;
    const next = body?._links?.next?.href;
    path = next ? new URL(next).pathname + new URL(next).search : undefined;
  }
  return undefined;
}

async function ensureApp(okta, label, body, log) {
  const existing = await findAppByLabel(okta, label);
  if (existing) {
    log(`reuse  app "${label}" (${existing.id})`);
    return existing;
  }
  const { body: created } = await okta.request('POST', '/api/v1/apps', body);
  log(`create app "${label}" (${created.id})`);
  return created;
}

async function ensureUser(okta, user, password, log) {
  const found = await okta.request('GET', `/api/v1/users/${encodeURIComponent(user.login)}`, undefined, {
    allow404: true,
  });
  if (found.status !== 404) {
    // --delete deactivates the user; reusing it would leave a user who cannot sign in.
    if (found.body?.status === 'DEPROVISIONED') {
      throw new Error(
        `User ${user.login} is deactivated, from an earlier --delete. Delete the user in Okta ` +
          '(Directory > People), or set testUser.login to a different email address, then run the script again.',
      );
    }
    log(`reuse  user ${user.login}`);
    return found.body;
  }
  if (!password) {
    throw new Error(`User ${user.login} does not exist; set OKTA_TEST_USER_PASSWORD so the script can create it.`);
  }
  const { body } = await okta.request('POST', '/api/v1/users?activate=true', {
    profile: { firstName: user.firstName, lastName: user.lastName, email: user.login, login: user.login },
    credentials: { password: { value: password } },
  });
  log(`create user ${user.login}`);
  return body;
}

async function ensureAssigned(okta, app, user, log) {
  const found = await okta.request('GET', `/api/v1/apps/${app.id}/users/${user.id}`, undefined, { allow404: true });
  if (found.status !== 404) return;
  await okta.request('POST', `/api/v1/apps/${app.id}/users`, { id: user.id, scope: 'USER' });
  log(`assign ${user.profile?.login ?? user.id} to "${app.label}"`);
}

async function ensureAgent(okta, name, kiroApp, { log, sleep }) {
  let agent = await findAgentForApp(okta, kiroApp);
  if (agent) {
    log(`reuse  AI agent "${agent.profile?.name}" (${agent.id})`);
  } else {
    const accepted = await okta.request('POST', `${AGENTS_API}/ai-agents`, {
      profile: { name, description: 'Kiro, for Enterprise-Managed Authorization of MCP servers' },
      signOnProvider: { type: 'EXISTING_APP', appInstanceId: kiroApp.id },
    });
    const operation = await awaitOperation(okta, accepted, { sleep });
    agent = operation?.resource?.id
      ? (await okta.request('GET', `${AGENTS_API}/ai-agents/${operation.resource.id}`)).body
      : await findAgentForApp(okta, kiroApp);
    if (!agent) throw new Error(`AI agent for "${kiroApp.label}" was registered but cannot be found`);
    log(`create AI agent "${agent.profile?.name}" (${agent.id})`);
  }
  if (agent.status !== 'ACTIVE') {
    const accepted = await okta.request('POST', `${AGENTS_API}/ai-agents/${agent.id}/lifecycle/activate`);
    await awaitOperation(okta, accepted, { sleep });
    log(`activate AI agent "${agent.profile?.name}"`);
  }
  return agent;
}

/**
 * Creates the agent's resource connection to each resource app, replacing one whose resource
 * indicator or client ID differs from the config, and returns the servers whose connection Okta
 * refused with a 400, which is how it answers while the app's XAA is off. Any other failure ends
 * the run.
 */
async function ensureConnections(okta, agent, apps, servers, orgId, log) {
  const { body: listed } = await okta.request('GET', `${AGENTS_API}/ai-agents/${agent.id}/connections?limit=200`);
  const connections = Array.isArray(listed) ? listed : (listed?.data ?? []);
  const waiting = [];
  for (const server of servers) {
    const app = apps[server.key];
    const orn = `orn:okta:idp:${orgId}:apps:${app.name}:${app.id}`;
    const existing = connections.find((connection) => connection.appInstance?.orn === orn);
    if (
      existing?.resourceIndicator === server.resourceUrl &&
      existing.clientIdAtResource === server.clientIdAtResource
    ) {
      log(`reuse  resource connection to "${app.label}"`);
      continue;
    }
    if (existing) {
      const path = `${AGENTS_API}/ai-agents/${agent.id}/connections/${existing.id}`;
      if (existing.status === 'ACTIVE') await okta.request('POST', `${path}/lifecycle/deactivate`);
      await okta.request('DELETE', path);
      log(`delete resource connection to "${app.label}", made with other values`);
    }
    try {
      await okta.request('POST', `${AGENTS_API}/ai-agents/${agent.id}/connections`, {
        connectionType: 'IDENTITY_ASSERTION_APP_INSTANCE',
        appInstance: { orn },
        clientIdAtResource: server.clientIdAtResource,
        resourceIndicator: server.resourceUrl,
        scopeCondition: 'ALL_SCOPES',
        scopes: ['*'],
      });
      log(`create resource connection to "${app.label}"`);
    } catch (error) {
      // A 400 with no cause given ("Resource connection validation failed") is also what a request
      // shape these Beta endpoints no longer accept gets; the message is logged so a tester can tell.
      if (error?.status !== 400) throw error;
      log(`wait   resource connection to "${app.label}": ${error.message}`);
      waiting.push(server);
    }
  }
  return waiting;
}

/**
 * Creates whatever of the test org is missing, and returns what the user still needs: the Kiro
 * app's client ID for `mcp.json`, the test user's Okta ID for the AWS role's trust policy, and the
 * servers whose resource connection Okta refused, whose XAA is most likely still off.
 */
export async function setUpTestOrg(okta, config, { password, log, sleep }) {
  const prefix = config.prefix ?? 'Kiro-EMA';
  const servers = testServers(config);
  const { body: org } = await okta.request('GET', '/api/v1/org');
  const kiroApp = await ensureApp(okta, prefix, kiroAppBody(prefix), log);
  const apps = {};
  for (const server of servers) {
    const label = `${prefix} ${server.label}`;
    apps[server.key] = await ensureApp(okta, label, resourceAppBody(label, server.resourceUrl), log);
  }
  const user = await ensureUser(okta, config.testUser, password, log);
  for (const app of [kiroApp, ...Object.values(apps)]) await ensureAssigned(okta, app, user, log);
  const agent = await ensureAgent(okta, `${prefix} agent`, kiroApp, { log, sleep });
  const waiting = await ensureConnections(okta, agent, apps, servers, org.id, log);
  const kiroClientId = kiroApp.credentials?.oauthClient?.client_id ?? kiroApp.id;
  const agentClientId = agent.oauthClient?.clientId;
  return {
    kiroClientId,
    agentClientId,
    testUserId: user.id,
    waiting: waiting.map((server) => ({ ...server, app: apps[server.key] })),
  };
}

/**
 * Deletes the AI agent and the apps the script creates, found by the prefix, and deactivates the
 * test user so its password and factors stop working. The user itself is kept, for the reader to
 * delete in Okta.
 */
export async function tearDownTestOrg(okta, config, { log, sleep }) {
  const prefix = config.prefix ?? 'Kiro-EMA';
  const kiroApp = await findAppByLabel(okta, prefix);
  const agent = kiroApp && (await findAgentForApp(okta, kiroApp));
  if (agent) {
    if (agent.status === 'ACTIVE') {
      const accepted = await okta.request('POST', `${AGENTS_API}/ai-agents/${agent.id}/lifecycle/deactivate`);
      await awaitOperation(okta, accepted, { sleep });
    }
    const accepted = await okta.request('DELETE', `${AGENTS_API}/ai-agents/${agent.id}`);
    await awaitOperation(okta, accepted, { sleep });
    log(`delete AI agent "${agent.profile.name}"`);
  }
  for (const label of [prefix, ...testServers(config).map((server) => `${prefix} ${server.label}`)]) {
    const app = await findAppByLabel(okta, label);
    if (!app) continue;
    if (app.status === 'ACTIVE') await okta.request('POST', `/api/v1/apps/${app.id}/lifecycle/deactivate`);
    await okta.request('DELETE', `/api/v1/apps/${app.id}`);
    log(`delete app "${label}"`);
  }
  const login = config.testUser?.login;
  if (login) {
    const user = await okta.request('GET', `/api/v1/users/${encodeURIComponent(login)}`, undefined, { allow404: true });
    if (user.status !== 404 && user.body?.status !== 'DEPROVISIONED') {
      // Never deactivate the administrator whose API token this is, in case testUser.login names them.
      const { body: me } = await okta.request('GET', '/api/v1/users/me');
      if (me?.id === user.body.id) {
        log(`keep   user ${login}: it is the API token's own user, not a test user`);
      } else {
        await okta.request('POST', `/api/v1/users/${user.body.id}/lifecycle/deactivate`);
        log(`deactivate user ${login}`);
      }
    }
  }
}

/** The CloudFormation template for the AWS side of the test, as the script runs it. */
const AWS_ROLE_TEMPLATE = fileURLToPath(new URL('./okta-ema-aws-role.yaml', import.meta.url));

/** The same template, as the report prints it for running from the repository root. */
const AWS_ROLE_TEMPLATE_IN_REPO = 'scripts/okta-ema-aws-role.yaml';

/**
 * The account and role name in an IAM role ARN, in any partition and with any path. Throws when
 * `roleArn` is not an IAM role ARN.
 */
export function roleArnParts(roleArn) {
  const match = /^arn:aws[\w-]*:iam::(\d{12}):role\/(?:[\w+=,.@-]+\/)*([\w+=,.@-]+)$/.exec(roleArn ?? '');
  if (!match) throw new Error(`servers.awsSignIn.roleArn is not an IAM role ARN: ${roleArn}`);
  return { account: match[1], roleName: match[2] };
}

/**
 * The stack that holds the AWS side of the test, from the config's `servers.awsSignIn`: its name,
 * the account and role name in `roleArn`, and the `aws` CLI arguments that deploy it, naming the
 * template as `templatePath`. The optional `servers.awsSignIn.aws` block names the stack (default
 * `kiro-ema-test`) and the `profile` and `region` the CLI uses. Throws when `roleArn` is not an IAM
 * role ARN.
 */
export function awsRoleStack(config, testUserId, { templatePath = AWS_ROLE_TEMPLATE } = {}) {
  const { roleArn, issuer, clientId, aws = {} } = config.servers.awsSignIn;
  if (typeof clientId !== 'string' || clientId.trim() === '') {
    throw new Error('servers.awsSignIn.clientId is missing. The AWS role allows only that client ID.');
  }
  const { account, roleName } = roleArnParts(roleArn);
  const name = aws.stackName ?? 'kiro-ema-test';
  const common = [...(aws.profile ? ['--profile', aws.profile] : []), ...(aws.region ? ['--region', aws.region] : [])];
  // Grouped so the report can print one group per line; `deployArgs` is all of them in order.
  const deployGroups = [
    ['cloudformation', 'deploy', '--template-file', templatePath, '--stack-name', name],
    ['--capabilities', 'CAPABILITY_NAMED_IAM', '--no-fail-on-empty-changeset', ...common],
    [
      '--parameter-overrides',
      `OktaOrgUrl=${config.orgUrl}`,
      `OktaUserId=${testUserId}`,
      `SignInIssuer=${issuer}`,
      `SignInClientId=${clientId}`,
      `RoleName=${roleName}`,
      // Passed explicitly: when updating a stack, `cloudformation deploy` keeps the stack's
      // existing value for any parameter not named here, so the template default alone would
      // leave an older stack on its previous policy.
      `PermissionsPolicyArn=${VIEW_ONLY_POLICY_ARN}`,
    ],
  ];
  return { name, account, roleName, common, deployGroups, deployArgs: deployGroups.flat() };
}

/**
 * Deploys `stack` with the `aws` CLI and returns the role ARN it outputs. Throws, deploying
 * nothing, when the CLI's credentials are for an account other than the one in the config's
 * `roleArn`, and throws when the deployed stack has no RoleArn output. `run(args)` runs `aws` with `args` and resolves its standard output.
 */
export async function deployAwsRole(stack, { run, log }) {
  const identity = JSON.parse(await run(['sts', 'get-caller-identity', '--output', 'json', ...stack.common]));
  if (identity.Account !== stack.account) {
    throw new Error(
      `The AWS credentials are for account ${identity.Account}, but servers.awsSignIn.roleArn is in ${stack.account}. ` +
        'Use credentials for that account (servers.awsSignIn.aws.profile), or fix the roleArn.',
    );
  }
  log(`deploy CloudFormation stack ${stack.name} in account ${stack.account} (this takes a minute)`);
  await run(stack.deployArgs);
  const outputs = JSON.parse(
    await run([
      'cloudformation',
      'describe-stacks',
      '--stack-name',
      stack.name,
      '--query',
      'Stacks[0].Outputs',
      '--output',
      'json',
      ...stack.common,
    ]),
  );
  const roleArn = outputs?.find((output) => output.OutputKey === 'RoleArn')?.OutputValue;
  if (!roleArn) throw new Error(`Stack ${stack.name} has no RoleArn output`);
  log(`deployed role ${roleArn}`);
  return roleArn;
}

/** The lines that tell the user which XAA values to enter for each app in `waiting`. */
function xaaLines(waiting) {
  const lines = [];
  for (const server of waiting) {
    lines.push(
      `  ${server.app.label}`,
      `    Issuer URL:          ${server.issuerUrl}`,
      `    Audience/tenant ID:  ${server.audience}`,
      '',
    );
  }
  return lines;
}

/**
 * A `confirmDeploy` for `runSetUp` that asks with `ask(question)`: an answer starting with y
 * agrees, anything else, Enter included, declines.
 */
export function confirmDeployByAsking(ask) {
  return async (stack) => {
    const answer = await ask(
      `Deploy CloudFormation stack ${stack.name} (role ${stack.roleName}) in AWS account ${stack.account}? [y/N] `,
    );
    return /^y/i.test(answer.trim());
  };
}

/**
 * The `prompt`, `run` and `confirmDeploy` options for `runSetUp`, from whether the script runs in
 * a `terminal` and its `--yes` and `--skip-aws` flags. `ask(question)` resolves the user's answer
 * and `runAws(args)` runs the `aws` CLI. `--yes` deploys without asking; without a terminal and
 * `--yes`, nothing deploys and nothing is asked.
 */
export function setUpInteraction({ terminal, yes, skipAws }, { ask, runAws }) {
  let confirmDeploy;
  if (yes) confirmDeploy = async () => true;
  else if (terminal) confirmDeploy = confirmDeployByAsking(ask);
  return { prompt: terminal ? ask : undefined, run: skipAws ? undefined : runAws, confirmDeploy };
}

/**
 * Sets up the test org, deploys the AWS stack when `confirmDeploy(stack)` resolves true, and, given
 * `prompt`, waits for the user to turn on XAA and then creates the resource connections, repeating
 * until none is missing or the user types q. `prompt(question)` resolves the user's answer. `run`
 * runs the `aws` CLI; the stack deploys only with both `run` and `confirmDeploy`. A failed deploy
 * is logged and the run goes on without it; a failed Okta call throws, also one made after the
 * stack is deployed. Throws, before changing anything, when `run` is given and `roleArn`
 * is not an IAM role ARN. Returns the last set-up result, the config with the role ARN in use, and
 * whether the stack was deployed.
 */
export async function runSetUp(okta, config, { prompt, run, confirmDeploy, ...deps }) {
  if (run) roleArnParts(config.servers.awsSignIn.roleArn);
  let result = await setUpTestOrg(okta, config, deps);
  let effective = config;
  let awsDeployed = false;
  if (run) {
    const stack = awsRoleStack(config, result.testUserId);
    if (confirmDeploy && (await confirmDeploy(stack))) {
      try {
        const roleArn = await deployAwsRole(stack, { run, log: deps.log });
        effective = { ...config, servers: { ...config.servers, awsSignIn: { ...config.servers.awsSignIn, roleArn } } };
        awsDeployed = true;
      } catch (error) {
        // The Okta side stands on its own, so the run goes on, and the report prints the deploy command.
        deps.log(
          `The AWS stack was not deployed: ${error instanceof Error ? error.message : String(error)}\n` +
            'Fix the AWS credentials and run again, or pass --skip-aws to leave the AWS step out.',
        );
      }
      // Outside the try: an Okta failure here is not a failed deploy, and ends the run.
      if (awsDeployed && effective.servers.awsSignIn.roleArn !== config.servers.awsSignIn.roleArn) {
        result = await setUpTestOrg(okta, effective, deps);
      }
    }
  }
  while (prompt && result.waiting.length > 0) {
    deps.log(
      [
        '',
        'Turn on XAA for each app below (Applications → the app → Machine Assignments → Callers →',
        'Cross-app access (XAA) → Enable), with these values:',
        '',
        ...xaaLines(result.waiting),
      ].join('\n'),
    );
    const answer = await prompt('Press Enter once XAA is on for these apps, or type q to stop: ');
    if (answer.trim().toLowerCase() === 'q') break;
    result = await setUpTestOrg(okta, effective, deps);
  }
  return { result, config: effective, awsDeployed };
}

/**
 * The warnings about `checks`, what `checkServerMetadata` found for the configured servers, one
 * string per line; empty when the metadata matched.
 */
export function metadataWarnings(checks) {
  const lines = [];
  if (checks.problems.length > 0) {
    lines.push(
      'WARNING: these XAA values do not match what the servers publish. Fix the config, or the value',
      'entered in Okta, so that each matches exactly:',
      ...checks.problems.map((problem) => `  - ${problem}`),
      '',
    );
  }
  if (checks.unreachable.length > 0) {
    lines.push(
      'Could not check these servers against their metadata; check their values by hand:',
      ...checks.unreachable.map((line) => `  - ${line}`),
      '',
    );
  }
  return lines;
}

/**
 * The instructions printed after a set-up run. `checks` is what `checkServerMetadata` found for
 * the configured servers.
 */
export function setUpReport(config, result, checks, { awsDeployed = false } = {}) {
  const lines = metadataWarnings(checks);
  if (result.agentClientId !== undefined && result.agentClientId !== result.kiroClientId) {
    lines.push(
      `WARNING: the AI agent's client ID (${result.agentClientId}) differs from the Kiro app's (${result.kiroClientId}).`,
      "Kiro presents one client ID for the sign-in and the ID-JAG request. Set the agent's client registration to",
      '"Client ID only" in Directory → AI Agents, and check the two match.',
      '',
    );
  }
  if (result.waiting.length > 0) {
    lines.push(
      'Turn on XAA for each app below (Applications → the app → Machine Assignments → Callers →',
      'Cross-app access (XAA) → Enable), then run this script again to create their connections:',
      '',
    );
    lines.push(...xaaLines(result.waiting));
  }
  lines.push(
    'Still to do outside Okta (see https://kiro.dev/docs/guides/organization-sign-in-okta/):',
    '  - Atlassian Administration (use a TEST Atlassian organization): turn on enterprise managed authentication,',
    `    trusted IdP ${config.orgUrl}. This trusts the test Okta org for every user of that Atlassian organization.`,
    '    Turn it off when you finish the tutorial.',
    `  - Okta: check that the "${config.prefix ?? 'Kiro-EMA'}" app's app sign-in policy requires two factors`,
    "    (Security > Authentication Policies > App sign-in). Okta's default, Any two factors, does.",
    `    Sign in as ${config.testUser.login} right away and set up a second factor, such as a passkey,`,
    '    so no one else can enroll one first.',
    ...(awsDeployed ? [] : awsDeployLines(config, result.testUserId)),
    '',
    '~/.kiro/settings/mcp.json:',
    JSON.stringify(kiroMcpJson(config, result.kiroClientId), null, 2),
  );
  return lines.join('\n');
}

/**
 * The report's AWS step: the deploy command the script itself would run, wrapped for a terminal,
 * or a pointer at `roleArn` when it is not an IAM role ARN.
 */
function awsDeployLines(config, testUserId) {
  const { roleArn } = config.servers.awsSignIn;
  let groups;
  try {
    groups = awsRoleStack(config, testUserId, { templatePath: AWS_ROLE_TEMPLATE_IN_REPO }).deployGroups;
  } catch (error) {
    return [`  - AWS: ${error instanceof Error ? error.message : String(error)}; fix it, then run this script again`];
  }
  const [first, ...rest] = groups.map((group) => group.join(' '));
  return [
    `  - AWS: create the role ${roleArn} in a sandbox account with`,
    `      aws ${[first, ...rest].join(' \\\n        ')}`,
  ];
}

if (isMainModule(import.meta.url)) {
  const { values } = parseArgs({
    options: {
      config: { type: 'string' },
      delete: { type: 'boolean' },
      'skip-aws': { type: 'boolean' },
      yes: { type: 'boolean' },
    },
  });
  if (!values.config) {
    console.error(
      'usage: OKTA_API_TOKEN=... node scripts/okta-ema-test-org.mjs --config <file> [--skip-aws] [--yes] [--delete]',
    );
    process.exit(2);
  }
  const apiToken = process.env.OKTA_API_TOKEN;
  if (!apiToken) {
    console.error('Set OKTA_API_TOKEN to an Okta API token (Security → API → Tokens).');
    process.exit(2);
  }
  const fileConfig = JSON.parse(readFileSync(values.config, 'utf8'));
  // The API token goes to orgUrl, so refuse anything but HTTPS before the first Okta call.
  if (typeof fileConfig.orgUrl !== 'string' || !fileConfig.orgUrl.startsWith('https://')) {
    console.error(`orgUrl must be your Okta organization's https:// URL, got ${JSON.stringify(fileConfig.orgUrl)}.`);
    process.exit(2);
  }
  const okta = oktaClient(fileConfig.orgUrl, apiToken, fetch);
  const deps = { log: (line) => console.log(line), sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)) };
  const terminal = process.stdin.isTTY && process.stdout.isTTY;
  // One interface per question: an open one keeps stdin in raw mode, where Ctrl-C does not stop the
  // script during the Okta calls or the deploy.
  const ask = async (question) => {
    const readline = createInterface({ input: process.stdin, output: process.stdout });
    try {
      return await readline.question(question);
    } finally {
      readline.close();
    }
  };
  // The program is the fixed `aws` CLI, run without a shell; the arguments come from the tester's own config.
  // nosemgrep: javascript.lang.security.detect-child-process.detect-child-process
  const runAws = async (args) => (await promisify(execFile)('aws', args, { maxBuffer: 16 * 1024 * 1024 })).stdout;
  try {
    if (values.delete) {
      await tearDownTestOrg(okta, fileConfig, deps);
    } else {
      const config = await withAtlassianIssuer(fileConfig, fetch);
      const checks = await checkServerMetadata(testServers(config), fetch);
      // Shown before the XAA wait too, since the values printed there come from the same config.
      const warnings = metadataWarnings(checks);
      if (warnings.length > 0) console.log(warnings.join('\n'));
      const done = await runSetUp(okta, config, {
        ...deps,
        password: process.env.OKTA_TEST_USER_PASSWORD,
        ...setUpInteraction({ terminal, yes: values.yes, skipAws: values['skip-aws'] }, { ask, runAws }),
      });
      console.log(`\n${setUpReport(done.config, done.result, checks, { awsDeployed: done.awsDeployed })}`);
    }
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
