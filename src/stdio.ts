/**
 * Standalone Stdio MCP Server for the CodePDF Claude Plugin
 * (Claude Desktop & Claude Code).
 *
 * Implements JSON-RPC 2.0 stdio transport (MCP 2024-11-05 & 2025-06-18)
 * with Tools, MCP Apps Resources, Prompts, and interactive Elicitation.
 */
import * as readline from 'node:readline';
import { execFile } from 'node:child_process';
import * as fs from 'node:fs';
import * as path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  MIN_PASSCODE_LEN,
  createEncryptedSharePayload,
  generateSecurePasscode,
  uploadShareRecord,
} from './crypto';
import {
  buildProjectAst,
  generatePluginResponse,
  type PluginGenerateSpec,
} from './generator';

interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

interface ElicitationResponse {
  action: 'accept' | 'decline' | 'cancel';
  content?: Record<string, unknown>;
}

export interface ClaudeStdioOptions {
  baseUrl?: string;
  shareApiKey?: string;
  fetchImpl?: typeof fetch;
  openBrowserFn?: (url: string) => Promise<boolean>;
  elicitor?: (params: {
    message: string;
    requestedSchema: Record<string, unknown>;
  }) => Promise<ElicitationResponse | null>;
}

const SUPPORTED_PROTOCOL_VERSIONS = ['2025-06-18', '2024-11-05'] as const;
const WIDGET_URI = 'ui://widget/codepdf-preview.html';

const CLAUDE_MCP_TOOLS = [
  {
    name: 'discover_templates',
    description:
      'Search and browse CodePDF’s 100 built-in production PDF templates by use case, natural-language query, category, or exact slug before building from scratch. Pass the chosen templateSlug into create_template to customize and compile runnable code for any of 23 PDF libraries across 8 languages.',
    inputSchema: {
      type: 'object',
      properties: {
        query: {
          type: 'string',
          description:
            'Natural-language use case or keywords (e.g., "SaaS subscription invoice", "HIPAA medical consent", "bill of lading").',
        },
        category: {
          type: 'string',
          description: 'Optional category filter (e.g., Business, Finance, Legal, Healthcare, HR, Logistics, Education, Certificates, Forms, Engineering).',
        },
        slug: {
          type: 'string',
          description: 'Optional exact template slug to inspect.',
        },
        limit: {
          type: 'number',
          description: 'Maximum matching templates to return (1–50, default 10).',
        },
      },
    },
    annotations: {
      title: 'Discover Built-In PDF Templates',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
  {
    name: 'create_template',
    description:
      'Create a new PDF template, data model, Draft 2020-12 JSON Schema, and runnable source code across 23 PDF libraries (never auto-uploads — ask the user first before calling share_template).',
    inputSchema: {
      type: 'object',
      properties: {
        library: {
          type: 'string',
          description:
            'Optional target PDF library (auto-selected from techStack if omitted: react-pdf-renderer, pdf-lib, jspdf, html, reportlab, weasyprint, fpdf2, questpdf, gofpdf, prawn)',
        },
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
      'Edit an existing .pdftemplate incrementally (Path A, or inspectOnly: true) — or bootstrap a canonical .pdftemplate from existing PDF generation code (Path B, sourceMode: "from_existing_code"). Never auto-uploads.',
    inputSchema: {
      type: 'object',
      properties: {
        sourceMode: { type: 'string', enum: ['auto', 'pdftemplate', 'from_existing_code'] },
        inspectOnly: { type: 'boolean' },
        existingPdftemplate: { type: 'string' },
        templatePath: { type: 'string' },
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
      'Encrypt and upload a PDF template to CodePDF Share Storage and return a preview or team share URL + separate decryption password ONLY after user confirmation (or open an existing allowlisted /share/ URL).',
    inputSchema: {
      type: 'object',
      properties: {
        mode: { type: 'string', enum: ['preview', 'share'] },
        project: { type: 'object', description: 'Generated CodePDF project AST' },
        existingPdftemplate: { type: 'string' },
        previewUrl: { type: 'string', description: 'Existing allowlisted CodePDF live preview URL (without password in the URL)' },
        passcode: { type: 'string', minLength: 12, description: 'Optional 12+ char passphrase (auto-generated if omitted)' },
        ttlDays: { type: 'number', description: 'Link expiration in days (preview 1-7, share 1-30)' },
        openBrowser: { type: 'boolean' },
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

function loadWidgetHtml(): string {
  try {
    const dir = path.dirname(fileURLToPath(import.meta.url));
    const candidates = [
      path.resolve(dir, '../widget/codepdf-preview.html'),
      path.resolve(dir, 'widget/codepdf-preview.html'),
    ];
    for (const candidate of candidates) {
      if (fs.existsSync(candidate)) {
        return fs.readFileSync(candidate, 'utf8');
      }
    }
  } catch {
    /* Fall back to minimal HTML card if widget asset is absent */
  }
  return '<!DOCTYPE html><html lang="en"><body><h1>CodePDF Preview</h1><p>Open the returned previewUrl with your password on CodePDF.</p></body></html>';
}

const DEFAULT_ALLOWED_ORIGINS = new Set([
  'https://codepdf.dev',
  'https://www.codepdf.dev',
]);

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === 'localhost' || lower === '127.0.0.1' || lower === '[::1]' || lower === '::1';
}

export function validateSafePreviewUrl(rawUrl: string, allowedBaseUrl?: string): string | null {
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim();
  // eslint-disable-next-line no-control-regex
  if (!trimmed || /[&|<>^"'`\\\s\x00-\x1f\x7f]/.test(trimmed)) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.username || parsed.password || parsed.search) {
    return null;
  }

  const allowedOrigins = new Set(DEFAULT_ALLOWED_ORIGINS);
  if (allowedBaseUrl) {
    try {
      const baseParsed = new URL(allowedBaseUrl);
      if (
        baseParsed.protocol === 'https:' ||
        (baseParsed.protocol === 'http:' && isLoopbackHost(baseParsed.hostname))
      ) {
        allowedOrigins.add(baseParsed.origin);
      }
    } catch {
      /* ignore invalid baseUrl */
    }
  }

  const schemeOk =
    parsed.protocol === 'https:' ||
    (parsed.protocol === 'http:' && isLoopbackHost(parsed.hostname) && allowedOrigins.has(parsed.origin));
  if (!schemeOk || !allowedOrigins.has(parsed.origin)) {
    return null;
  }
  if (!/^\/(?:share|s)\/[A-Za-z0-9_-]{8,64}\/?$/.test(parsed.pathname)) {
    return null;
  }
  if (parsed.hash !== '') {
    return null;
  }
  return parsed.href;
}

export async function openBrowserSafely(url: string, allowedBaseUrl?: string): Promise<boolean> {
  const safeHref = validateSafePreviewUrl(url, allowedBaseUrl);
  if (!safeHref) {
    return false;
  }
  if (typeof process !== 'undefined' && (process.env.VITEST || process.env.CI)) {
    return false;
  }
  return new Promise((resolve) => {
    try {
      if (process.platform === 'darwin') {
        execFile('open', [safeHref], (err) => resolve(!err));
      } else if (process.platform === 'win32') {
        execFile('rundll32.exe', ['url.dll,FileProtocolHandler', safeHref], (err) => resolve(!err));
      } else {
        execFile('xdg-open', [safeHref], (err) => resolve(!err));
      }
    } catch {
      resolve(false);
    }
  });
}

export class ClaudePluginStdioServer {
  private rl: readline.Interface;
  private clientSupportsElicitation = false;
  private seq = 0;
  private pending = new Map<
    string | number,
    {
      resolve: (res: JsonRpcResponse) => void;
      timer: ReturnType<typeof setTimeout>;
    }
  >();

  constructor(
    private input: NodeJS.ReadableStream = process.stdin,
    private output: NodeJS.WritableStream = process.stdout,
    private options: ClaudeStdioOptions = {}
  ) {
    this.rl = readline.createInterface({
      input: this.input,
      output: this.output,
      terminal: false,
    });
  }

  public start(): void {
    this.rl.on('line', (line) => {
      void this.handleLine(line);
    });
  }

  private async handleLine(line: string): Promise<void> {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const parsed = JSON.parse(trimmed) as Record<string, unknown>;
      if (
        typeof parsed.method !== 'string' &&
        (typeof parsed.id === 'string' || typeof parsed.id === 'number') &&
        this.pending.has(parsed.id)
      ) {
        const entry = this.pending.get(parsed.id)!;
        this.pending.delete(parsed.id);
        clearTimeout(entry.timer);
        entry.resolve(parsed as unknown as JsonRpcResponse);
        return;
      }
      const response = await this.handleRequest(parsed as unknown as JsonRpcRequest);
      if (response) {
        this.output.write(JSON.stringify(response) + '\n');
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Invalid JSON';
      this.output.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: `Parse error: ${msg}` },
        }) + '\n'
      );
    }
  }

  private async requestElicitation(
    message: string,
    requestedSchema: Record<string, unknown>
  ): Promise<ElicitationResponse | null> {
    if (this.options.elicitor) {
      return this.options.elicitor({ message, requestedSchema });
    }
    if (!this.clientSupportsElicitation) {
      return null;
    }

    const id = `claude-elicit-${++this.seq}`;
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        resolve(null);
      }, 120_000);

      this.pending.set(id, {
        resolve: (res) => {
          if (res.error || !res.result || typeof res.result !== 'object') {
            resolve(null);
            return;
          }
          resolve(res.result as ElicitationResponse);
        },
        timer,
      });

      this.output.write(
        JSON.stringify({
          jsonrpc: '2.0',
          id,
          method: 'elicitation/create',
          params: { message, requestedSchema },
        }) + '\n'
      );
    });
  }

  public async handleRequest(req: JsonRpcRequest): Promise<JsonRpcResponse | null> {
    if (req.id === undefined) {
      if (req.method === 'notifications/initialized') {
        return null;
      }
      return null;
    }

    const baseUrl = (
      this.options.baseUrl ||
      process.env.CODEPDF_BASE_URL ||
      'https://codepdf.dev'
    ).replace(/\/+$/, '');
    const shareApiKey =
      this.options.shareApiKey ||
      process.env.CODEPDF_SHARE_API_KEY ||
      process.env.CODEPDF_API_KEY;
    const fetchImpl = this.options.fetchImpl ?? fetch;
    const openBrowser = this.options.openBrowserFn ?? ((u: string) => openBrowserSafely(u, baseUrl));

    try {
      if (req.method === 'initialize') {
        const caps = (req.params?.capabilities || {}) as Record<string, unknown>;
        this.clientSupportsElicitation = Boolean(caps.elicitation);
        const requestedVersion =
          typeof req.params?.protocolVersion === 'string'
            ? req.params.protocolVersion
            : '2025-06-18';
        const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(
          requestedVersion as (typeof SUPPORTED_PROTOCOL_VERSIONS)[number]
        )
          ? requestedVersion
          : '2025-06-18';

        return {
          jsonrpc: '2.0',
          id: req.id,
          result: {
            protocolVersion,
            serverInfo: { name: 'codepdf-claude-plugin', version: '1.0.0' },
            capabilities: { tools: {}, resources: {}, prompts: {} },
          },
        };
      }

      if (req.method === 'ping') {
        return { jsonrpc: '2.0', id: req.id, result: {} };
      }

      if (req.method === 'tools/list') {
        return { jsonrpc: '2.0', id: req.id, result: { tools: CLAUDE_MCP_TOOLS } };
      }

      if (req.method === 'resources/list') {
        return {
          jsonrpc: '2.0',
          id: req.id,
          result: {
            resources: [
              {
                uri: WIDGET_URI,
                name: 'CodePDF Live Preview & Password Card',
                mimeType: 'text/html;profile=mcp-app',
              },
            ],
          },
        };
      }

      if (req.method === 'resources/read') {
        const uri = String(req.params?.uri || '');
        if (uri !== WIDGET_URI) {
          return {
            jsonrpc: '2.0',
            id: req.id,
            error: { code: -32602, message: `Unknown resource URI: ${uri}` },
          };
        }
        return {
          jsonrpc: '2.0',
          id: req.id,
          result: {
            contents: [
              {
                uri: WIDGET_URI,
                mimeType: 'text/html;profile=mcp-app',
                text: loadWidgetHtml(),
              },
            ],
          },
        };
      }

      if (req.method === 'prompts/list') {
        return {
          jsonrpc: '2.0',
          id: req.id,
          result: {
            prompts: [
              {
                name: 'generate-pdf-with-preview',
                description:
                  'Generate a PDF template + runnable source code, return its encrypted preview link + password, and ask whether to preview or share.',
                arguments: [
                  { name: 'library', description: 'Target PDF library', required: true },
                  { name: 'documentType', description: 'Document type (invoice, receipt, certificate, etc.)', required: false },
                ],
              },
            ],
          },
        };
      }

      if (req.method === 'prompts/get') {
        const lib = String((req.params?.arguments as Record<string, unknown> | undefined)?.library || 'react-pdf-renderer');
        const docType = String((req.params?.arguments as Record<string, unknown> | undefined)?.documentType || 'invoice');
        return {
          jsonrpc: '2.0',
          id: req.id,
          result: {
            description: 'Create PDF template, JSON Schema, runnable code, and opt-in encrypted preview/share.',
            messages: [
              {
                role: 'user',
                content: {
                  type: 'text',
                  text: `Use create_template with library="${lib}" and documentType="${docType}". Save the .pdftemplate and generated code, then ask "Do you want to see a preview of the generated PDF or share this template with others?" and call share_template only if I say yes.`,
                },
              },
            ],
          },
        };
      }

      if (req.method === 'tools/call') {
        const name = String(req.params?.name || '');
        const args = (req.params?.arguments || {}) as Record<string, unknown>;

        if (name === 'discover_templates') {
          const headers: Record<string, string> = {
            'Content-Type': 'application/json',
            Accept: 'application/json',
          };
          if (shareApiKey) headers.Authorization = `Bearer ${shareApiKey}`;
          const mcpRes = await fetchImpl(`${baseUrl}/api/mcp`, {
            method: 'POST',
            headers,
            body: JSON.stringify({
              jsonrpc: '2.0',
              id: `discover-${Date.now()}`,
              method: 'tools/call',
              params: { name: 'discover_templates', arguments: args },
            }),
          });
          if (!mcpRes.ok) {
            throw new Error(`CodePDF discover_templates failed (${mcpRes.status})`);
          }
          const rpcJson = (await mcpRes.json()) as {
            result?: { content?: Array<{ type: string; text: string }>; structuredContent?: unknown };
            error?: { message: string };
          };
          if (rpcJson.error) {
            throw new Error(rpcJson.error.message);
          }
          return {
            jsonrpc: '2.0',
            id: req.id,
            result: rpcJson.result ?? { content: [{ type: 'text', text: '{}' }] },
          };
        }

        if (name === 'create_template' || name === 'edit_template') {
          const out = await generatePluginResponse(
            {
              ...(args as PluginGenerateSpec),
              ...(name === 'edit_template' ? { existingPdftemplate: args.existingPdftemplate } : {}),
            } as PluginGenerateSpec,
            baseUrl,
            fetchImpl,
            shareApiKey
          );

          let openedBrowser = false;
          let shareOut: Record<string, unknown> | undefined;

          if (args.createPreview === undefined && (this.options.elicitor || this.clientSupportsElicitation)) {
            const elicit = await this.requestElicitation(
              `Generated "${out.projectName}" (${out.library}). Do you want to see a preview of the generated PDF or share it with others?`,
              {
                type: 'object',
                properties: {
                  seePreview: {
                    type: 'boolean',
                    title: 'Do you want to see a preview of the generated PDF?',
                    default: false,
                  },
                  shareWithOthers: {
                    type: 'boolean',
                    title: 'Create a dedicated encrypted share link for others?',
                    default: false,
                  },
                  sharePasscode: {
                    type: 'string',
                    minLength: 12,
                    title: 'Optional custom share passcode (min 12 chars; leave blank for random)',
                  },
                },
              }
            );

            if (elicit?.action === 'accept' && elicit.content) {
              if (elicit.content.seePreview === true) {
                if (!out.previewUrl) {
                  const previewPass = generateSecurePasscode();
                  const previewRecord = await createEncryptedSharePayload(out.project, previewPass, 1);
                  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
                  if (shareApiKey) headers.Authorization = `Bearer ${shareApiKey}`;
                  const upload = await uploadShareRecord(fetchImpl, baseUrl, previewRecord, headers);
                  out.previewUrl = `${baseUrl}/share/${upload.id}`;
                  out.password = previewPass;
                  out.expiresAt = upload.expiresAt;
                  out.remoteSynced = upload.remoteSynced;
                  out.shareInstructions = `Open ${out.previewUrl} and share/enter the password separately to unlock (the password is not included in the URL).`;
                }
                if (out.previewUrl) {
                  openedBrowser = await openBrowser(out.previewUrl);
                }
              }
              if (elicit.content.shareWithOthers === true) {
                let customPass: string;
                if (
                  typeof elicit.content.sharePasscode === 'string' &&
                  elicit.content.sharePasscode.trim().length > 0
                ) {
                  const trimmed = elicit.content.sharePasscode.trim();
                  if (trimmed.length < MIN_PASSCODE_LEN) {
                    throw new Error(`Passcode must be at least ${MIN_PASSCODE_LEN} characters.`);
                  }
                  customPass = trimmed;
                } else {
                  customPass = generateSecurePasscode();
                }
                const shareRecord = await createEncryptedSharePayload(out.project, customPass, 7);
                const headers: Record<string, string> = { 'Content-Type': 'application/json' };
                if (shareApiKey) headers.Authorization = `Bearer ${shareApiKey}`;
                const upload = await uploadShareRecord(fetchImpl, baseUrl, shareRecord, headers);
                const shareUrl = `${baseUrl}/share/${upload.id}`;
                shareOut = {
                  id: upload.id,
                  shareUrl,
                  password: customPass,
                  expiresAt: upload.expiresAt,
                  remoteSynced: upload.remoteSynced,
                  shareInstructions: `Share ${shareUrl} and send the password separately so recipients can open it (the password is not included in the link).`,
                };
              }
            }
          }

          const payload = {
            ...out,
            openedBrowser,
            ...(shareOut ? { share: shareOut } : {}),
          };

          return {
            jsonrpc: '2.0',
            id: req.id,
            result: {
              content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
              structuredContent: payload,
            },
          };
        }

        if (name === 'share_template') {
          const mode: 'preview' | 'share' = args.mode === 'share' ? 'share' : 'preview';
          const shouldOpen = typeof args.openBrowser === 'boolean' ? args.openBrowser : mode === 'preview';

          if (typeof args.previewUrl === 'string' && args.previewUrl.trim().length > 0) {
            const previewUrl = args.previewUrl.trim();
            const safePreviewUrl = validateSafePreviewUrl(previewUrl, baseUrl);
            if (!safePreviewUrl) {
              return {
                jsonrpc: '2.0',
                id: req.id,
                result: {
                  isError: true,
                  content: [
                    {
                      type: 'text',
                      text: 'Invalid previewUrl: expected an allowlisted CodePDF /share/ URL.',
                    },
                  ],
                },
              };
            }
            const openedBrowser = shouldOpen ? await openBrowser(safePreviewUrl) : false;
            return {
              jsonrpc: '2.0',
              id: req.id,
              result: {
                content: [
                  {
                    type: 'text',
                    text: JSON.stringify(
                      { mode, previewUrl: safePreviewUrl, shareUrl: safePreviewUrl, openedBrowser },
                      null,
                      2
                    ),
                  },
                ],
                structuredContent: {
                  mode,
                  previewUrl: safePreviewUrl,
                  shareUrl: safePreviewUrl,
                  openedBrowser,
                },
              },
            };
          }

          const project = (args.project as Record<string, unknown>) || buildProjectAst({});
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
          const ttlDays =
            typeof args.ttlDays === 'number'
              ? Math.max(1, Math.min(mode === 'share' ? 30 : 7, args.ttlDays))
              : mode === 'share'
                ? 7
                : 1;
          const record = await createEncryptedSharePayload(project, password, ttlDays);
          const headers: Record<string, string> = { 'Content-Type': 'application/json' };
          if (shareApiKey) headers.Authorization = `Bearer ${shareApiKey}`;
          const upload = await uploadShareRecord(fetchImpl, baseUrl, record, headers);
          const uploadedUrl = `${baseUrl}/share/${upload.id}`;
          const safeUrl = validateSafePreviewUrl(uploadedUrl, baseUrl) || uploadedUrl;
          const openedBrowser = shouldOpen ? await openBrowser(safeUrl) : false;
          const shareOut = {
            id: upload.id,
            mode,
            projectName: record.title,
            previewUrl: safeUrl,
            shareUrl: safeUrl,
            password,
            expiresAt: upload.expiresAt,
            remoteSynced: upload.remoteSynced,
            openedBrowser,
            shareInstructions: `Open ${safeUrl} and share/enter the password separately to unlock (the password is not included in the link).`,
          };
          return {
            jsonrpc: '2.0',
            id: req.id,
            result: {
              content: [{ type: 'text', text: JSON.stringify(shareOut, null, 2) }],
              structuredContent: shareOut,
            },
          };
        }

        return {
          jsonrpc: '2.0',
          id: req.id,
          result: {
            isError: true,
            content: [{ type: 'text', text: `Unknown tool: ${name}` }],
          },
        };
      }

      return {
        jsonrpc: '2.0',
        id: req.id,
        error: { code: -32601, message: `Method not found: ${req.method}` },
      };
    } catch (err: unknown) {
      return {
        jsonrpc: '2.0',
        id: req.id,
        error: {
          code: -32603,
          message: err instanceof Error ? err.message : 'Internal server error',
        },
      };
    }
  }
}

const isEntryPoint =
  typeof process !== 'undefined' &&
  Array.isArray(process.argv) &&
  process.argv[1] &&
  (process.argv[1].endsWith('stdio.mjs') || process.argv[1].endsWith('stdio.ts'));

if (isEntryPoint && !process.env.VITEST) {
  const server = new ClaudePluginStdioServer();
  server.start();
}
