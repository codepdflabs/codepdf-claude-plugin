/**
 * Cloudflare Worker Remote Streamable HTTP MCP Endpoint
 * for the CodePDF Claude Plugin (claude.ai Connectors & Claude Code `--transport http`).
 */
import widgetHtml from '../widget/codepdf-preview.html';
import {
  MIN_PASSCODE_LEN,
  createEncryptedSharePayload,
  generateSecurePasscode,
  uploadShareRecord,
} from './crypto';
import {
  generatePluginResponse,
  type PluginGenerateSpec,
} from './generator';

export interface CloudflareRateLimiter {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export interface Env {
  CODEPDF_BASE_URL?: string;
  PLUGIN_API_KEY?: string;
  PLUGIN_REQUIRE_AUTH?: string;
  CODEPDF_SHARE_API_KEY?: string;
  TRUST_PROXY?: string;
  PLUGIN_RATE_LIMITER?: CloudflareRateLimiter;
}

const MAX_BODY_BYTES = 524_288;
const MAX_RATE_BUCKETS = 5_000;
const WIDGET_URI = 'ui://widget/codepdf-preview.html';
const DEFAULT_ALLOWED_ORIGINS = new Set([
  'https://codepdf.dev',
  'https://www.codepdf.dev',
]);

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key, Mcp-Session-Id',
};

const ipRateBuckets = new Map<string, number[]>();

async function checkPluginRateLimit(
  request: Request,
  env: Env,
  limit = 40
): Promise<{ allowed: boolean; remaining: number }> {
  const cfIp = request.headers.get('cf-connecting-ip')?.trim();
  const xffIp =
    env.TRUST_PROXY === 'true'
      ? request.headers.get('x-forwarded-for')?.split(',')[0]?.trim()
      : undefined;
  const ip = cfIp || xffIp || 'unknown';

  if (env.PLUGIN_RATE_LIMITER) {
    try {
      const nativeRes = await env.PLUGIN_RATE_LIMITER.limit({ key: `claude-plugin:${ip}` });
      if (!nativeRes.success) {
        return { allowed: false, remaining: 0 };
      }
    } catch {
      /* Fall back to per-isolate sliding window if native binding fails */
    }
  }

  const now = Date.now();
  if (ipRateBuckets.size > MAX_RATE_BUCKETS) {
    for (const [k, tsList] of ipRateBuckets.entries()) {
      const active = tsList.filter((ts) => now - ts < 60_000);
      if (active.length === 0) ipRateBuckets.delete(k);
      else ipRateBuckets.set(k, active);
    }
    while (ipRateBuckets.size > MAX_RATE_BUCKETS) {
      const oldest = ipRateBuckets.keys().next().value;
      if (!oldest) break;
      ipRateBuckets.delete(oldest);
    }
  }
  const hits = (ipRateBuckets.get(ip) || []).filter((ts) => now - ts < 60_000);
  if (hits.length >= limit) {
    return { allowed: false, remaining: 0 };
  }
  hits.push(now);
  ipRateBuckets.set(ip, hits);
  return { allowed: true, remaining: Math.max(0, limit - hits.length) };
}

async function constantTimeDigestMatch(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [da, db] = await Promise.all([
    globalThis.crypto.subtle.digest('SHA-256', enc.encode(a)),
    globalThis.crypto.subtle.digest('SHA-256', enc.encode(b)),
  ]);
  const ba = new Uint8Array(da);
  const bb = new Uint8Array(db);
  let diff = a.length === b.length ? 0 : 1;
  for (let i = 0; i < ba.length; i++) {
    diff |= ba[i] ^ bb[i];
  }
  return diff === 0;
}

async function authorize(
  request: Request,
  env: Env
): Promise<{ allowed: boolean; status: number; error?: string }> {
  const requireAuth = (env.PLUGIN_REQUIRE_AUTH || 'false').trim().toLowerCase() === 'true';
  const configuredKey = (env.PLUGIN_API_KEY || '').trim();

  if (requireAuth && !configuredKey) {
    return {
      allowed: false,
      status: 503,
      error: 'Plugin authentication is required, but PLUGIN_API_KEY is not configured.',
    };
  }

  const auth = request.headers.get('authorization') || '';
  const bearer = /^bearer\s+/i.test(auth) ? auth.replace(/^bearer\s+/i, '').trim() : '';
  const token = bearer || (request.headers.get('x-api-key') || '').trim();

  if (token) {
    if (!configuredKey) {
      return {
        allowed: false,
        status: 401,
        error: 'API key authentication is not configured on this server.',
      };
    }
    const ok = await constantTimeDigestMatch(token, configuredKey);
    return ok ? { allowed: true, status: 200 } : { allowed: false, status: 401, error: 'Unauthorized' };
  }

  if (requireAuth) {
    return { allowed: false, status: 401, error: 'Unauthorized' };
  }
  return { allowed: true, status: 200 };
}

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === 'localhost' || lower === '127.0.0.1' || lower === '[::1]' || lower === '::1';
}

function validateSafePreviewUrl(rawUrl: string, allowedBaseUrl: string): string | null {
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  // eslint-disable-next-line no-control-regex
  if (!trimmed || /[&|<>^"'`\\\s\x00-\x1f\x7f]/.test(trimmed)) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.username || parsed.password || parsed.search) return null;
  const allowedOrigins = new Set(DEFAULT_ALLOWED_ORIGINS);
  try {
    const baseParsed = new URL(allowedBaseUrl);
    if (
      baseParsed.protocol === 'https:' ||
      (baseParsed.protocol === 'http:' && isLoopbackHost(baseParsed.hostname))
    ) {
      allowedOrigins.add(baseParsed.origin);
    }
  } catch {
    /* ignore */
  }
  if (!allowedOrigins.has(parsed.origin)) return null;
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname))) {
    return null;
  }
  if (!/^\/(?:share|s)\/[A-Za-z0-9_-]{8,64}\/?$/.test(parsed.pathname)) return null;
  if (parsed.hash !== '') return null;
  return parsed.href;
}

async function readBoundedText(
  request: Request,
  maxBytes = MAX_BODY_BYTES
): Promise<{ ok: true; text: string } | { ok: false; status: 400 | 413 }> {
  const declaredLen = Number(request.headers.get('content-length') || '0');
  if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
    return { ok: false, status: 413 };
  }
  if (request.body && typeof request.body.getReader === 'function') {
    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let byteLength = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        byteLength += value.byteLength;
        if (byteLength > maxBytes) {
          await reader.cancel().catch(() => {});
          return { ok: false, status: 413 };
        }
        chunks.push(value);
      }
      const merged = new Uint8Array(byteLength);
      let offset = 0;
      for (const chunk of chunks) {
        merged.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return { ok: true, text: new TextDecoder().decode(merged) };
    } catch {
      return { ok: false, status: 400 };
    }
  }
  try {
    const rawText = await request.text();
    if (new TextEncoder().encode(rawText).byteLength > maxBytes) {
      return { ok: false, status: 413 };
    }
    return { ok: true, text: rawText };
  } catch {
    return { ok: false, status: 400 };
  }
}

const REMOTE_TOOLS = [
  {
    name: 'create_template',
    description:
      'Create a new PDF template, data model, Draft 2020-12 JSON Schema, and runnable code across 23 libraries (never auto-uploads — ask the user before calling share_template).',
    inputSchema: {
      type: 'object',
      properties: {
        library: { type: 'string' },
        techStack: { type: 'object' },
        projectContext: { type: 'object' },
        codeStructure: { type: 'string', enum: ['file', 'folder'] },
        templateSlug: { type: 'string' },
        documentType: {
          type: 'string',
          enum: ['invoice', 'receipt', 'resume', 'certificate', 'report', 'proposal', 'letter', 'custom'],
        },
        title: { type: 'string' },
        subtitle: { type: 'string' },
        companyName: { type: 'string' },
        accentColor: { type: 'string' },
        pageSize: { type: 'string' },
        orientation: { type: 'string', enum: ['portrait', 'landscape'] },
        fields: { type: 'array' },
        table: { type: 'object' },
        sections: { type: 'array' },
        folder: { type: 'string' },
        testsFolder: { type: 'string' },
        includeTests: { type: 'boolean' },
      },
    },
    _meta: {
      ui: { resourceUri: WIDGET_URI },
    },
    annotations: {
      title: 'Create PDF Template, Schema & Code',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
  },
  {
    name: 'edit_template',
    description:
      'Edit an existing .pdftemplate incrementally (Path A) or bootstrap one from existing PDF generation code (Path B, sourceMode: "from_existing_code").',
    inputSchema: {
      type: 'object',
      properties: {
        sourceMode: { type: 'string', enum: ['auto', 'pdftemplate', 'from_existing_code'] },
        inspectOnly: { type: 'boolean' },
        existingPdftemplate: { type: 'string' },
        sourceCodePath: { type: 'string' },
        existingCode: { type: 'string' },
        library: { type: 'string' },
        techStack: { type: 'object' },
        title: { type: 'string' },
        accentColor: { type: 'string' },
        fields: { type: 'array' },
        table: { type: 'object' },
        sections: { type: 'array' },
        edits: { type: 'array' },
      },
    },
    _meta: {
      ui: { resourceUri: WIDGET_URI },
    },
    annotations: {
      title: 'Edit PDF Template or Bootstrap from Code',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
  },
  {
    name: 'share_template',
    description:
      'Encrypt and publish a live preview (mode="preview") or team share URL (mode="share") + separate decryption password ONLY after the user confirms.',
    inputSchema: {
      type: 'object',
      properties: {
        mode: { type: 'string', enum: ['preview', 'share'] },
        project: { type: 'object' },
        existingPdftemplate: { type: 'string' },
        previewUrl: { type: 'string' },
        passcode: { type: 'string', minLength: 12, description: 'Optional 12+ char passphrase (auto-generated if omitted)' },
        ttlDays: { type: 'number' },
      },
    },
    _meta: {
      ui: { resourceUri: WIDGET_URI },
    },
    annotations: {
      title: 'Share or Preview Encrypted PDF Template',
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
  },
];

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS });
    }

    const url = new URL(request.url);
    const baseUrl = (env.CODEPDF_BASE_URL || 'https://codepdf.dev').replace(/\/+$/, '');

    if (request.method === 'GET' && url.pathname === '/health') {
      return new Response(
        JSON.stringify({ ok: true, service: 'codepdf-claude-plugin', protocolVersion: '2025-06-18' }),
        { status: 200, headers: { 'Content-Type': 'application/json', ...CORS } }
      );
    }

    if (request.method === 'GET' && url.pathname === '/widget/codepdf-preview.html') {
      return new Response(widgetHtml, {
        status: 200,
        headers: { 'Content-Type': 'text/html; charset=utf-8', ...CORS },
      });
    }

    const rate = await checkPluginRateLimit(request, env, 40);
    if (!rate.allowed) {
      return new Response(JSON.stringify({ error: 'Rate limit exceeded. Try again shortly.' }), {
        status: 429,
        headers: {
          'Content-Type': 'application/json',
          'Cache-Control': 'no-store',
          'Retry-After': '60',
          'X-RateLimit-Remaining': '0',
          ...CORS,
        },
      });
    }

    const authRes = await authorize(request, env);
    if (!authRes.allowed) {
      return new Response(JSON.stringify({ error: authRes.error || 'Unauthorized' }), {
        status: authRes.status,
        headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...CORS },
      });
    }

    const requireAuth = (env.PLUGIN_REQUIRE_AUTH || 'false').trim().toLowerCase() === 'true';
    const rateHeaders = { 'X-RateLimit-Remaining': String(rate.remaining) };

    if (url.pathname === '/mcp') {
      if (request.method === 'GET') {
        return new Response(
          JSON.stringify({
            protocolVersion: '2025-06-18',
            serverInfo: { name: 'codepdf-claude-plugin', version: '1.0.0' },
            capabilities: { tools: {}, resources: {}, prompts: {} },
            tools: REMOTE_TOOLS,
          }),
          {
            status: 200,
            headers: {
              'Content-Type': 'application/json',
              ...(requireAuth
                ? { 'Cache-Control': 'private, no-store', Vary: 'Authorization, X-API-Key' }
                : {}),
              ...rateHeaders,
              ...CORS,
            },
          }
        );
      }

      if (request.method === 'POST') {
        const bodyRead = await readBoundedText(request, MAX_BODY_BYTES);
        if (!bodyRead.ok) {
          if (bodyRead.status === 413) {
            return new Response(
              JSON.stringify({
                jsonrpc: '2.0',
                id: null,
                error: { code: -32600, message: 'Request body exceeds 512 KiB limit' },
              }),
              { status: 413, headers: { 'Content-Type': 'application/json', ...rateHeaders, ...CORS } }
            );
          }
          return new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: null,
              error: { code: -32700, message: 'Parse error: Unable to read request body' },
            }),
            { status: 400, headers: { 'Content-Type': 'application/json', ...rateHeaders, ...CORS } }
          );
        }
        const rawText = bodyRead.text;

        let rpc: {
          id?: string | number | null;
          method?: string;
          params?: Record<string, unknown>;
        };
        try {
          rpc = JSON.parse(rawText) as typeof rpc;
        } catch {
          return new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: null,
              error: { code: -32700, message: 'Parse error: Invalid JSON' },
            }),
            { status: 400, headers: { 'Content-Type': 'application/json', ...rateHeaders, ...CORS } }
          );
        }

        if (rpc.id === undefined) {
          return new Response(null, { status: 202, headers: { ...rateHeaders, ...CORS } });
        }

        if (rpc.method === 'initialize') {
          return new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                protocolVersion: '2025-06-18',
                serverInfo: { name: 'codepdf-claude-plugin', version: '1.0.0' },
                capabilities: { tools: {}, resources: {}, prompts: {} },
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json', ...rateHeaders, ...CORS } }
          );
        }

        if (rpc.method === 'ping') {
          return new Response(
            JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: {} }),
            { status: 200, headers: { 'Content-Type': 'application/json', ...rateHeaders, ...CORS } }
          );
        }

        if (rpc.method === 'tools/list') {
          return new Response(
            JSON.stringify({ jsonrpc: '2.0', id: rpc.id, result: { tools: REMOTE_TOOLS } }),
            { status: 200, headers: { 'Content-Type': 'application/json', ...rateHeaders, ...CORS } }
          );
        }

        if (rpc.method === 'resources/list') {
          return new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                resources: [
                  {
                    uri: WIDGET_URI,
                    name: 'CodePDF Live Preview & Password Card',
                    mimeType: 'text/html;profile=mcp-app',
                  },
                ],
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json', ...rateHeaders, ...CORS } }
          );
        }

        if (rpc.method === 'resources/read') {
          return new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                contents: [
                  {
                    uri: WIDGET_URI,
                    mimeType: 'text/html;profile=mcp-app',
                    text: widgetHtml,
                  },
                ],
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json', ...rateHeaders, ...CORS } }
          );
        }

        if (rpc.method === 'prompts/list') {
          return new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                prompts: [
                  {
                    name: 'generate-pdf-with-preview',
                    description: 'Generate PDF template, runnable code, and encrypted preview + password.',
                  },
                ],
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json', ...rateHeaders, ...CORS } }
          );
        }

        if (rpc.method === 'prompts/get') {
          return new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                description: 'Create PDF template, JSON Schema, runnable code, and opt-in encrypted preview/share.',
                messages: [
                  {
                    role: 'user',
                    content: {
                      type: 'text',
                      text: 'Call create_template (or edit_template for existing templates/code), save .pdftemplate + code, and ask whether to preview or share via share_template.',
                    },
                  },
                ],
              },
            }),
            { status: 200, headers: { 'Content-Type': 'application/json', ...rateHeaders, ...CORS } }
          );
        }

        if (rpc.method === 'tools/call') {
          const toolName = String(rpc.params?.name || '');
          const args = (rpc.params?.arguments || {}) as Record<string, unknown>;

          try {
            if (toolName === 'create_template' || toolName === 'edit_template') {
              const out = await generatePluginResponse(
                args as PluginGenerateSpec,
                baseUrl,
                fetch,
                env.CODEPDF_SHARE_API_KEY
              );
              return new Response(
                JSON.stringify({
                  jsonrpc: '2.0',
                  id: rpc.id,
                  result: {
                    content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
                    structuredContent: out,
                  },
                }),
                {
                  status: 200,
                  headers: {
                    'Content-Type': 'application/json',
                    'Cache-Control': 'no-store',
                    ...rateHeaders,
                    ...CORS,
                  },
                }
              );
            }

            if (toolName === 'share_template') {
              const mode: 'preview' | 'share' = args.mode === 'share' ? 'share' : 'preview';
              if (typeof args.previewUrl === 'string' && args.previewUrl.trim().length > 0) {
                const previewUrl = args.previewUrl.trim();
                const safePreviewUrl = validateSafePreviewUrl(previewUrl, baseUrl);
                if (!safePreviewUrl) {
                  return new Response(
                    JSON.stringify({
                      jsonrpc: '2.0',
                      id: rpc.id,
                      result: {
                        isError: true,
                        content: [
                          {
                            type: 'text',
                            text: 'Invalid previewUrl: expected an allowlisted CodePDF /share/ URL.',
                          },
                        ],
                      },
                    }),
                    { status: 200, headers: { 'Content-Type': 'application/json', ...rateHeaders, ...CORS } }
                  );
                }
                return new Response(
                  JSON.stringify({
                    jsonrpc: '2.0',
                    id: rpc.id,
                    result: {
                      content: [
                        {
                          type: 'text',
                          text: `Open this URL in your browser to see the live PDF preview:\n${safePreviewUrl}`,
                        },
                      ],
                      structuredContent: {
                        mode,
                        previewUrl: safePreviewUrl,
                        shareUrl: safePreviewUrl,
                        openedBrowser: false,
                      },
                    },
                  }),
                  { status: 200, headers: { 'Content-Type': 'application/json', ...rateHeaders, ...CORS } }
                );
              }

              if (!args.project || typeof args.project !== 'object') {
                return new Response(
                  JSON.stringify({
                    jsonrpc: '2.0',
                    id: rpc.id,
                    result: {
                      isError: true,
                      content: [
                        {
                          type: 'text',
                          text: 'Provide "project" to encrypt and share, or an allowlisted CodePDF /share/ URL.',
                        },
                      ],
                    },
                  }),
                  { status: 200, headers: { 'Content-Type': 'application/json', ...rateHeaders, ...CORS } }
                );
              }

              const project = args.project as Record<string, unknown>;
              let password: string;
              if (typeof args.passcode === 'string' && args.passcode.trim().length > 0) {
                const trimmed = args.passcode.trim();
                if (trimmed.length < MIN_PASSCODE_LEN) {
                  throw new Error(`Passcode must be at least ${MIN_PASSCODE_LEN} characters.`);
                }
                password = trimmed;
              } else {
                password = generateSecurePasscode();
              }
              const record = await createEncryptedSharePayload(
                project,
                password,
                typeof args.ttlDays === 'number'
                  ? Math.max(1, Math.min(mode === 'share' ? 30 : 7, args.ttlDays))
                  : mode === 'share'
                    ? 7
                    : 1
              );
              const headers: Record<string, string> = { 'Content-Type': 'application/json' };
              if (env.CODEPDF_SHARE_API_KEY) {
                headers.Authorization = `Bearer ${env.CODEPDF_SHARE_API_KEY}`;
              }
              const upload = await uploadShareRecord(fetch, baseUrl, record, headers);
              const linkUrl = `${baseUrl}/share/${upload.id}`;
              const shareOut = {
                id: upload.id,
                mode,
                projectName: record.title,
                previewUrl: linkUrl,
                shareUrl: linkUrl,
                password,
                expiresAt: upload.expiresAt,
                remoteSynced: upload.remoteSynced,
                openedBrowser: false,
                shareInstructions: `Open ${linkUrl} and share/enter the password separately to unlock (the password is not included in the link).`,
              };
              return new Response(
                JSON.stringify({
                  jsonrpc: '2.0',
                  id: rpc.id,
                  result: {
                    content: [{ type: 'text', text: JSON.stringify(shareOut, null, 2) }],
                    structuredContent: shareOut,
                  },
                }),
                {
                  status: 200,
                  headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...rateHeaders, ...CORS },
                }
              );
            }
          } catch (err) {
            const msg = err instanceof Error ? err.message : 'Tool execution failed.';
            return new Response(
              JSON.stringify({
                jsonrpc: '2.0',
                id: rpc.id,
                result: {
                  isError: true,
                  content: [{ type: 'text', text: msg }],
                },
              }),
              {
                status: 200,
                headers: {
                  'Content-Type': 'application/json',
                  'Cache-Control': 'no-store',
                  ...rateHeaders,
                  ...CORS,
                },
              }
            );
          }
        }
      }
    }

    return new Response(JSON.stringify({ error: 'Not Found' }), {
      status: 404,
      headers: { 'Content-Type': 'application/json', ...rateHeaders, ...CORS },
    });
  },
};
