#!/usr/bin/env node

// integrations/plugins/claude/src/stdio.ts
import * as readline from "node:readline";
import { execFile } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

// integrations/plugins/claude/src/crypto.ts
var MAGIC = "CODEPDF1";
var STATIC_KEY_MATERIAL = "codepdf-static-v1-key";
var STATIC_SALT = "codepdf-salt";
var LAYER1_PBKDF2_ITERATIONS = 1e5;
var SHARE_PBKDF2_ITERATIONS = 6e5;
var MIN_PASSCODE_LEN = 12;
var MAX_SHARE_TEMPLATE_BYTES = 900 * 1024;
var MAX_SHARE_COMPONENTS = 500;
var PASSCODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
var UNBIASED_CUTOFF = Math.floor(256 / PASSCODE_ALPHABET.length) * PASSCODE_ALPHABET.length;
function toHex(buffer) {
  return Array.from(new Uint8Array(buffer)).map((b) => b.toString(16).padStart(2, "0")).join("");
}
function generateShareId() {
  const bytes = globalThis.crypto.getRandomValues(new Uint8Array(24));
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function generateSecurePasscode() {
  let chars = "";
  while (chars.length < 16) {
    const bytes = globalThis.crypto.getRandomValues(new Uint8Array(32));
    for (let i = 0; i < bytes.length && chars.length < 16; i++) {
      if (bytes[i] < UNBIASED_CUTOFF) {
        chars += PASSCODE_ALPHABET[bytes[i] % PASSCODE_ALPHABET.length];
      }
    }
  }
  return `Craft-${chars.slice(0, 8)}-${chars.slice(8, 16)}`;
}
async function deriveAesKey(secret, salt, iterations) {
  const encoder = new TextEncoder();
  const keyMaterial = await globalThis.crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  let bits;
  try {
    bits = await globalThis.crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt: salt.buffer.slice(salt.byteOffset, salt.byteOffset + salt.byteLength),
        iterations,
        hash: "SHA-256"
      },
      keyMaterial,
      512
    );
  } catch (err) {
    if (iterations > LAYER1_PBKDF2_ITERATIONS) {
      bits = await globalThis.crypto.subtle.deriveBits(
        {
          name: "PBKDF2",
          salt: salt.buffer.slice(salt.byteOffset, salt.byteOffset + salt.byteLength),
          iterations: LAYER1_PBKDF2_ITERATIONS,
          hash: "SHA-256"
        },
        keyMaterial,
        512
      );
    } else {
      throw err;
    }
  }
  const all = new Uint8Array(bits);
  const aesKey = await globalThis.crypto.subtle.importKey(
    "raw",
    all.slice(0, 32),
    { name: "AES-GCM" },
    false,
    ["encrypt"]
  );
  return { aesKey, verifierKeyBytes: all.slice(32, 64) };
}
async function encryptLayer1(project) {
  const encoder = new TextEncoder();
  const { aesKey: key } = await deriveAesKey(
    STATIC_KEY_MATERIAL,
    encoder.encode(STATIC_SALT),
    LAYER1_PBKDF2_ITERATIONS
  );
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const plaintext = encoder.encode(JSON.stringify(project, null, 2));
  const ciphertext = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    plaintext
  );
  const magicBytes = encoder.encode(MAGIC);
  const out = new Uint8Array(magicBytes.length + iv.length + ciphertext.byteLength);
  out.set(magicBytes, 0);
  out.set(iv, magicBytes.length);
  out.set(new Uint8Array(ciphertext), magicBytes.length + iv.length);
  return out.buffer;
}
async function doubleEncryptProject(project, passcode) {
  const layer1 = await encryptLayer1(project);
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const { aesKey: key, verifierKeyBytes } = await deriveAesKey(
    passcode,
    salt,
    SHARE_PBKDF2_ITERATIONS
  );
  const ciphertext = await globalThis.crypto.subtle.encrypt(
    { name: "AES-GCM", iv: iv.buffer },
    key,
    layer1
  );
  const authSalt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const authInput = new Uint8Array(authSalt.length + verifierKeyBytes.length);
  authInput.set(authSalt, 0);
  authInput.set(verifierKeyBytes, authSalt.length);
  const authHash = await globalThis.crypto.subtle.digest(
    "SHA-256",
    authInput.buffer
  );
  return {
    ciphertextHex: toHex(ciphertext),
    saltHex: toHex(salt.buffer),
    ivHex: toHex(iv.buffer),
    authSaltHex: toHex(authSalt.buffer),
    passcodeHashHex: toHex(authHash)
  };
}
async function createEncryptedSharePayload(project, passcode, ttlDays = 7) {
  if (!passcode || passcode.length < MIN_PASSCODE_LEN) {
    throw new Error(`Passcode must be at least ${MIN_PASSCODE_LEN} characters.`);
  }
  const components = project.components || {};
  const keys = Object.keys(components);
  if (keys.length > MAX_SHARE_COMPONENTS) {
    throw new Error(`Project exceeds maximum allowed component count (${MAX_SHARE_COMPONENTS}).`);
  }
  const elementCount = Object.values(components).filter(
    (n) => n && n.type !== "Document" && n.type !== "Page"
  ).length;
  if (elementCount < 2) {
    throw new Error("Project must contain at least two content elements to share.");
  }
  const serializedBytes = new TextEncoder().encode(JSON.stringify(project, null, 2)).byteLength;
  if (serializedBytes > MAX_SHARE_TEMPLATE_BYTES) {
    throw new Error(
      `Template size (${Math.round(serializedBytes / 1024)} KB) exceeds the 900 KB limit for URL sharing.`
    );
  }
  const id = generateShareId();
  const now = /* @__PURE__ */ new Date();
  const clampedDays = Math.min(30, Math.max(1, Math.round(ttlDays)));
  const expiresAt = new Date(now.getTime() + clampedDays * 864e5).toISOString();
  const encrypted = await doubleEncryptProject(project, passcode);
  return {
    id,
    title: typeof project.projectName === "string" && project.projectName.trim() ? project.projectName.trim() : "Generated PDF Design",
    ...encrypted,
    revision: 1,
    createdAt: now.toISOString(),
    updatedAt: now.toISOString(),
    expiresAt,
    elementCount
  };
}
async function uploadShareRecord(fetchImpl, baseUrl, record, headers = { "Content-Type": "application/json" }) {
  const { id: provisionalId, authSaltHex: _as, passcodeHashHex: _ph, ...payload } = record;
  void _as;
  void _ph;
  try {
    const res = await fetchImpl(`${baseUrl}/api/share`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify(payload)
    });
    if (res.ok) {
      const body = await res.json().catch(() => null);
      if (body && typeof body.id === "string" && /^[A-Za-z0-9_-]{16,64}$/.test(body.id)) {
        return {
          id: body.id,
          expiresAt: typeof body.expiresAt === "string" ? body.expiresAt : record.expiresAt,
          remoteSynced: true
        };
      }
    }
  } catch {
  }
  return { id: provisionalId, expiresAt: record.expiresAt, remoteSynced: false };
}

// integrations/plugins/claude/src/generator.ts
var LIBRARY_META = {
  "react-pdf-renderer": {
    language: "tsx",
    extension: "tsx",
    installCommand: "npm install @react-pdf/renderer react",
    docsUrl: "https://react-pdf.org"
  },
  "pdf-lib": {
    language: "typescript",
    extension: "ts",
    installCommand: "npm install pdf-lib",
    docsUrl: "https://pdf-lib.js.org"
  },
  jspdf: {
    language: "typescript",
    extension: "ts",
    installCommand: "npm install jspdf",
    docsUrl: "https://artskydj.github.io/jsPDF/docs/jsPDF.html"
  },
  html: {
    language: "html",
    extension: "html",
    installCommand: "Open directly in any browser and print to PDF",
    docsUrl: "https://developer.mozilla.org/en-US/docs/Web/CSS/@page"
  },
  reportlab: {
    language: "python",
    extension: "py",
    installCommand: "pip install reportlab",
    docsUrl: "https://www.reportlab.com/docs/reportlab-userguide.pdf"
  },
  weasyprint: {
    language: "python",
    extension: "py",
    installCommand: "pip install weasyprint",
    docsUrl: "https://doc.courtbouillon.org/weasyprint/"
  },
  fpdf2: {
    language: "python",
    extension: "py",
    installCommand: "pip install fpdf2",
    docsUrl: "https://py-pdf.github.io/fpdf2/"
  },
  questpdf: {
    language: "csharp",
    extension: "cs",
    installCommand: "dotnet add package QuestPDF",
    docsUrl: "https://www.questpdf.com"
  },
  gofpdf: {
    language: "go",
    extension: "go",
    installCommand: "go get github.com/jung-kurt/gofpdf",
    docsUrl: "https://pkg.go.dev/github.com/jung-kurt/gofpdf"
  },
  prawn: {
    language: "ruby",
    extension: "rb",
    installCommand: "gem install prawn",
    docsUrl: "https://prawnpdf.org"
  }
};
function buildProjectAst(spec) {
  const now = (/* @__PURE__ */ new Date()).toISOString();
  const docType = spec.documentType || "invoice";
  const title = spec.title || (docType === "invoice" ? "INVOICE" : docType === "receipt" ? "PAYMENT RECEIPT" : docType === "certificate" ? "CERTIFICATE OF ACHIEVEMENT" : docType === "resume" ? "CURRICULUM VITAE" : "PDF DOCUMENT");
  const subtitle = spec.subtitle || `Prepared via CodePDF \xB7 ${now.slice(0, 10)}`;
  const company = spec.companyName || "Acme Studio";
  const accent = spec.accentColor || "#171717";
  const pageSize = (spec.pageSize || "A4").toUpperCase();
  const orientation = spec.orientation === "landscape" ? "landscape" : "portrait";
  const library = spec.library || "react-pdf-renderer";
  const fields = spec.fields && spec.fields.length > 0 ? spec.fields : [
    { name: "clientName", label: "Client Name", type: "string", sampleValue: "Northwind Traders" },
    { name: "documentId", label: "Document ID", type: "string", sampleValue: "DOC-2026-001" },
    { name: "totalAmount", label: "Total Amount", type: "string", sampleValue: "$1,250.00" }
  ];
  const dataModel = fields.map((f) => ({
    name: f.name,
    label: f.label || f.name,
    type: f.type || "string",
    sampleValue: f.sampleValue ?? ""
  }));
  const sampleData = {};
  for (const field of dataModel) {
    sampleData[field.name] = field.sampleValue;
  }
  const inferTextBindings = (text) => {
    if (!text.includes("{{")) return void 0;
    const single = text.match(/^\{\{\s*([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s*\}\}$/);
    return {
      content: {
        mode: single ? "dynamic" : "expression",
        expression: single ? single[1] : text
      }
    };
  };
  const components = {
    root: {
      id: "root",
      type: "Document",
      props: { title, creator: "CodePDF Claude Plugin" },
      style: {},
      children: ["page-1"],
      parent: null,
      label: "Document"
    },
    "page-1": {
      id: "page-1",
      type: "Page",
      props: { size: pageSize, orientation, wrap: true },
      style: { padding: 0, backgroundColor: "#ffffff" },
      children: ["banner-1", "company-1", "title-1", "subtitle-1", "divider-1"],
      parent: "root",
      label: "Page 1"
    },
    "banner-1": {
      id: "banner-1",
      type: "View",
      props: {},
      style: { position: "absolute", top: 0, left: 0, width: 595, height: 88, backgroundColor: accent },
      children: [],
      parent: "page-1",
      label: "Header Banner"
    },
    "company-1": {
      id: "company-1",
      type: "Text",
      props: { content: company },
      ...inferTextBindings(company) ? { bindings: inferTextBindings(company) } : {},
      style: { position: "absolute", top: 20, left: 40, width: 400, fontSize: 10, fontWeight: "bold", color: "#e5e7eb" },
      children: [],
      parent: "page-1",
      label: "Company Name"
    },
    "title-1": {
      id: "title-1",
      type: "Text",
      props: { content: title },
      ...inferTextBindings(title) ? { bindings: inferTextBindings(title) } : {},
      style: { position: "absolute", top: 38, left: 40, width: 515, fontSize: 22, fontWeight: "bold", color: "#ffffff" },
      children: [],
      parent: "page-1",
      label: "Title"
    },
    "subtitle-1": {
      id: "subtitle-1",
      type: "Text",
      props: { content: subtitle },
      ...inferTextBindings(subtitle) ? { bindings: inferTextBindings(subtitle) } : {},
      style: { position: "absolute", top: 66, left: 40, width: 515, fontSize: 10, color: "#d1d5db" },
      children: [],
      parent: "page-1",
      label: "Subtitle"
    },
    "divider-1": {
      id: "divider-1",
      type: "HorizontalLine",
      props: { thickness: 1, color: "#e5e7eb", lineStyle: "solid", length: 515 },
      style: { position: "absolute", top: 108, left: 40, width: 515 },
      children: [],
      parent: "page-1",
      label: "Divider"
    }
  };
  const componentOrder = ["root", "page-1", "banner-1", "company-1", "title-1", "subtitle-1", "divider-1"];
  let y = 128;
  let hasHeaderImage = false;
  fields.slice(0, 8).forEach((f, idx) => {
    if (f.type === "array" && spec.table?.arrayFieldName === f.name) return;
    const id = `field-${idx + 1}`;
    if (f.type === "image") {
      const placeInHeader = !hasHeaderImage;
      hasHeaderImage = true;
      components[id] = {
        id,
        type: "Image",
        props: { src: f.sampleValue || `{{${f.name}}}`, objectFit: "contain" },
        bindings: { src: { mode: "dynamic", expression: f.name } },
        style: placeInHeader ? { position: "absolute", top: 16, left: 495, width: 60, height: 56 } : { position: "absolute", top: y, left: 40, width: 120, height: 48 },
        children: [],
        parent: "page-1",
        label: f.label || f.name
      };
      components["page-1"].children.push(id);
      componentOrder.push(id);
      if (!placeInHeader) y += 56;
      return;
    }
    if (f.type === "boolean") {
      components[id] = {
        id,
        type: "Boolean",
        props: {
          checked: f.sampleValue === "true",
          label: f.label || f.name,
          displayStyle: "checkbox"
        },
        bindings: { checked: { mode: "dynamic", expression: f.name } },
        style: { position: "absolute", top: y, left: 40, width: 515, fontSize: 11, color: "#111827" },
        children: [],
        parent: "page-1",
        label: f.label || f.name
      };
      components["page-1"].children.push(id);
      componentOrder.push(id);
      y += 22;
      return;
    }
    if (f.type === "array") {
      components[id] = {
        id,
        type: "List",
        props: { items: [`{{${f.name}}}`], markerType: "bullet", dataBinding: f.name },
        bindings: { items: { mode: "dynamic", expression: `${f.name}[].Value` } },
        style: { position: "absolute", top: y, left: 40, width: 515, fontSize: 11, color: "#111827" },
        children: [],
        parent: "page-1",
        label: f.label || f.name
      };
      components["page-1"].children.push(id);
      componentOrder.push(id);
      y += 36;
      return;
    }
    const fieldContent = `${f.label || f.name}: {{${f.name}}}`;
    components[id] = {
      id,
      type: "Text",
      props: { content: fieldContent },
      bindings: inferTextBindings(fieldContent),
      style: { position: "absolute", top: y, left: 40, width: 515, fontSize: 11, color: "#111827" },
      children: [],
      parent: "page-1",
      label: f.label || f.name
    };
    components["page-1"].children.push(id);
    componentOrder.push(id);
    y += 22;
  });
  if (spec.table && spec.table.headers.length > 0) {
    const id = "table-1";
    components[id] = {
      id,
      type: "Table",
      props: {
        columns: spec.table.headers.length,
        enableHeader: true,
        headerLabels: spec.table.headers,
        dataMode: spec.table.arrayFieldName ? "dynamic" : "static",
        rows: spec.table.rows || [spec.table.headers.map((h) => `Sample ${h}`)],
        dataBinding: spec.table.arrayFieldName || ""
      },
      style: { position: "absolute", top: y + 10, left: 40, width: 515 },
      children: [],
      parent: "page-1",
      label: "Data Table"
    };
    components["page-1"].children.push(id);
    componentOrder.push(id);
  }
  return {
    version: "1.0.0",
    projectName: title,
    targetLibrary: library,
    createdAt: now,
    updatedAt: now,
    metadata: {
      title,
      creator: "CodePDF Claude Plugin",
      defaultPageSize: pageSize,
      defaultOrientation: orientation
    },
    fonts: [],
    components,
    componentOrder,
    dataModel,
    sampleData
  };
}
function emitStandaloneFallbackCode(library, project) {
  const title = String(project.projectName || "Generated PDF");
  if (library === "reportlab" || library === "weasyprint" || library === "fpdf2") {
    return `from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import A4

def generate_pdf(output_path="output.pdf"):
    c = canvas.Canvas(output_path, pagesize=A4)
    c.setFont("Helvetica-Bold", 20)
    c.drawString(40, 780, ${JSON.stringify(title)})
    c.save()

if __name__ == "__main__":
    generate_pdf()
`;
  }
  return `import React from 'react';
import { Document, Page, Text, View, StyleSheet } from '@react-pdf/renderer';

const styles = StyleSheet.create({
  page: { padding: 40, backgroundColor: '#ffffff' },
  title: { fontSize: 22, fontWeight: 'bold', marginBottom: 12 },
});

export const GeneratedPdf = () => (
  <Document title={${JSON.stringify(title)}}>
    <Page size="A4" style={styles.page}>
      <View><Text style={styles.title}>{${JSON.stringify(title)}}</Text></View>
    </Page>
  </Document>
);
`;
}
async function generatePluginResponse(spec, baseUrl, fetchImpl = fetch, shareApiKey) {
  const normalizedBase = baseUrl.replace(/\/+$/, "");
  const library = spec.library || "react-pdf-renderer";
  try {
    const headers = { "Content-Type": "application/json" };
    if (shareApiKey) headers.Authorization = `Bearer ${shareApiKey}`;
    const rawSpec = spec;
    const toolName = rawSpec.existingPdftemplate || rawSpec.sourceMode === "from_existing_code" ? "edit_template" : "create_template";
    const mcpRes = await fetchImpl(`${normalizedBase}/api/mcp`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: "claude-plugin-gen",
        method: "tools/call",
        params: {
          name: toolName,
          arguments: { ...spec, library }
        }
      })
    });
    if (mcpRes.ok) {
      const rpc = await mcpRes.json();
      const baseResult = rpc.result?.structuredContent ?? (rpc.result?.content?.[0]?.text ? JSON.parse(rpc.result.content[0].text) : void 0);
      if (baseResult) {
        if (spec.createPreview === true && baseResult.project) {
          const shareRes = await fetchImpl(`${normalizedBase}/api/mcp`, {
            method: "POST",
            headers,
            body: JSON.stringify({
              jsonrpc: "2.0",
              id: "claude-plugin-share",
              method: "tools/call",
              params: {
                name: "share_template",
                arguments: {
                  project: baseResult.project,
                  mode: "preview",
                  passcode: spec.passcode,
                  ttlDays: spec.ttlDays
                }
              }
            })
          });
          if (shareRes.ok) {
            const shareRpc = await shareRes.json();
            const s = shareRpc.result?.structuredContent;
            if (s) {
              baseResult.previewUrl = s.previewUrl;
              baseResult.password = s.password;
              baseResult.expiresAt = s.expiresAt;
              baseResult.remoteSynced = s.remoteSynced;
              baseResult.shareInstructions = s.shareInstructions;
            }
          }
        }
        return baseResult;
      }
    }
  } catch {
  }
  const project = buildProjectAst(spec);
  const code = emitStandaloneFallbackCode(library, project);
  const meta = LIBRARY_META[library] || LIBRARY_META["react-pdf-renderer"];
  const isFallbackFontLib = [
    "pdf-lib",
    "xhtml2pdf",
    "pdfbox",
    "dompdf",
    "fpdf-php",
    "printpdf",
    "lopdf",
    "pdf-writer",
    "gofpdf"
  ].includes(library);
  const customFontSupport = isFallbackFontLib ? {
    autoEmbedded: false,
    level: "manual-or-fallback",
    badgeLabel: "Standard 14 Fallback (Manual Custom TTF)",
    note: `Generated ${library} code defaults to PDF Standard 14 fonts (Helvetica/Times/Courier); wire local .ttf assets manually for custom typefaces.`
  } : {
    autoEmbedded: true,
    level: "auto-embedded",
    badgeLabel: "Auto Custom Fonts",
    note: "Generated code automatically embeds or registers custom ProjectFont .ttf/URL entries."
  };
  const cleanFont = spec.fontFamily?.trim();
  const isStandardFont = !cleanFont || ["helvetica", "times-roman", "times", "times new roman", "courier", "courier new", "arial", "sans-serif", "serif", "monospace"].includes(
    cleanFont.toLowerCase()
  );
  const fallbackWarnings = !isStandardFont && isFallbackFontLib ? [
    `[Custom Fonts] Special Font Falls Back to Standard PDF Font: Special font(s) (${cleanFont}) are not automatically embedded in generated ${library} code and will render using PDF Standard 14 fonts (Helvetica/Times/Courier). ${customFontSupport.note}`
  ] : void 0;
  let previewUrl;
  let password;
  let expiresAt;
  let shareInstructions;
  let remoteSynced = false;
  if (spec.createPreview === true) {
    if (typeof spec.passcode === "string" && spec.passcode.trim().length > 0) {
      const trimmed = spec.passcode.trim();
      if (trimmed.length < MIN_PASSCODE_LEN) {
        throw new Error(`Passcode must be at least ${MIN_PASSCODE_LEN} characters.`);
      }
      password = trimmed;
    } else {
      password = generateSecurePasscode();
    }
    const record = await createEncryptedSharePayload(project, password, spec.ttlDays ?? 7);
    const shareHeaders = { "Content-Type": "application/json" };
    if (shareApiKey) shareHeaders.Authorization = `Bearer ${shareApiKey}`;
    const upload = await uploadShareRecord(fetchImpl, normalizedBase, record, shareHeaders);
    remoteSynced = upload.remoteSynced;
    previewUrl = `${normalizedBase}/share/${upload.id}`;
    expiresAt = upload.expiresAt;
    shareInstructions = `Open ${previewUrl} and share/enter the password separately to unlock (the password is not included in the URL).`;
  }
  return {
    projectName: String(project.projectName),
    library,
    language: meta.language,
    extension: meta.extension,
    installCommand: meta.installCommand,
    docsUrl: meta.docsUrl,
    customFontSupport,
    ...fallbackWarnings ? { warnings: fallbackWarnings } : {},
    code,
    previewUrl,
    password,
    expiresAt,
    ...shareInstructions ? { shareInstructions } : {},
    remoteSynced,
    project,
    promptUser: {
      previewQuestion: "Do you want to see the PDF preview?",
      shareQuestion: "Would you like to share this template with others? (Send the link and password separately.)"
    }
  };
}

// integrations/plugins/claude/src/stdio.ts
var SUPPORTED_PROTOCOL_VERSIONS = ["2025-06-18", "2024-11-05"];
var WIDGET_URI = "ui://widget/codepdf-preview.html";
var CLAUDE_MCP_TOOLS = [
  {
    name: "create_template",
    description: "Create a new PDF template, data model, Draft 2020-12 JSON Schema, and runnable source code across 23 PDF libraries (never auto-uploads \u2014 ask the user first before calling share_template).",
    inputSchema: {
      type: "object",
      properties: {
        library: {
          type: "string",
          description: "Optional target PDF library (auto-selected from techStack if omitted: react-pdf-renderer, pdf-lib, jspdf, html, reportlab, weasyprint, fpdf2, questpdf, gofpdf, prawn)"
        },
        techStack: { type: "object" },
        templateSlug: { type: "string" },
        documentType: {
          type: "string",
          enum: ["invoice", "receipt", "resume", "certificate", "report", "proposal", "letter", "custom"]
        },
        title: { type: "string" },
        subtitle: { type: "string" },
        companyName: { type: "string" },
        accentColor: { type: "string" },
        pageSize: { type: "string" },
        orientation: { type: "string", enum: ["portrait", "landscape"] },
        fields: { type: "array" },
        table: { type: "object" },
        sections: { type: "array" },
        folder: { type: "string" }
      }
    },
    _meta: {
      ui: { resourceUri: WIDGET_URI }
    },
    annotations: {
      title: "Create PDF Template, Schema & Code",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true
    }
  },
  {
    name: "edit_template",
    description: 'Edit an existing .pdftemplate incrementally (Path A, or inspectOnly: true) \u2014 or bootstrap a canonical .pdftemplate from existing PDF generation code (Path B, sourceMode: "from_existing_code"). Never auto-uploads.',
    inputSchema: {
      type: "object",
      properties: {
        sourceMode: { type: "string", enum: ["auto", "pdftemplate", "from_existing_code"] },
        inspectOnly: { type: "boolean" },
        existingPdftemplate: { type: "string" },
        templatePath: { type: "string" },
        sourceCodePath: { type: "string" },
        existingCode: { type: "string" },
        library: { type: "string" },
        techStack: { type: "object" },
        title: { type: "string" },
        accentColor: { type: "string" },
        fields: { type: "array" },
        table: { type: "object" },
        sections: { type: "array" },
        edits: { type: "array" }
      }
    },
    _meta: {
      ui: { resourceUri: WIDGET_URI }
    },
    annotations: {
      title: "Edit PDF Template or Bootstrap from Code",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true
    }
  },
  {
    name: "share_template",
    description: "Encrypt and upload a PDF template to CodePDF Share Storage and return a preview or team share URL + separate decryption password ONLY after user confirmation (or open an existing allowlisted /share/ URL).",
    inputSchema: {
      type: "object",
      properties: {
        mode: { type: "string", enum: ["preview", "share"] },
        project: { type: "object", description: "Generated CodePDF project AST" },
        existingPdftemplate: { type: "string" },
        previewUrl: { type: "string", description: "Existing allowlisted CodePDF live preview URL (without password in the URL)" },
        passcode: { type: "string", minLength: 12, description: "Optional 12+ char passphrase (auto-generated if omitted)" },
        ttlDays: { type: "number", description: "Link expiration in days (preview 1-7, share 1-30)" },
        openBrowser: { type: "boolean" }
      }
    },
    _meta: {
      ui: { resourceUri: WIDGET_URI }
    },
    annotations: {
      title: "Share or Preview Encrypted PDF Template",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true
    }
  }
];
function loadWidgetHtml() {
  try {
    const dir = path.dirname(fileURLToPath(import.meta.url));
    const candidates = [
      path.resolve(dir, "../widget/codepdf-preview.html"),
      path.resolve(dir, "widget/codepdf-preview.html")
    ];
    for (const candidate of candidates) {
      if (fs.existsSync(candidate)) {
        return fs.readFileSync(candidate, "utf8");
      }
    }
  } catch {
  }
  return '<!DOCTYPE html><html lang="en"><body><h1>CodePDF Preview</h1><p>Open the returned previewUrl with your password on CodePDF.</p></body></html>';
}
var DEFAULT_ALLOWED_ORIGINS = /* @__PURE__ */ new Set([
  "https://codepdf.dev",
  "https://www.codepdf.dev"
]);
function isLoopbackHost(hostname) {
  const lower = hostname.toLowerCase();
  return lower === "localhost" || lower === "127.0.0.1" || lower === "[::1]" || lower === "::1";
}
function validateSafePreviewUrl(rawUrl, allowedBaseUrl) {
  if (typeof rawUrl !== "string") return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || /[&|<>^"'`\\\s\x00-\x1f\x7f]/.test(trimmed)) {
    return null;
  }
  let parsed;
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
      if (baseParsed.protocol === "https:" || baseParsed.protocol === "http:" && isLoopbackHost(baseParsed.hostname)) {
        allowedOrigins.add(baseParsed.origin);
      }
    } catch {
    }
  }
  const schemeOk = parsed.protocol === "https:" || parsed.protocol === "http:" && isLoopbackHost(parsed.hostname) && allowedOrigins.has(parsed.origin);
  if (!schemeOk || !allowedOrigins.has(parsed.origin)) {
    return null;
  }
  if (!/^\/(?:share|s)\/[A-Za-z0-9_-]{8,64}\/?$/.test(parsed.pathname)) {
    return null;
  }
  if (parsed.hash !== "") {
    return null;
  }
  return parsed.href;
}
async function openBrowserSafely(url, allowedBaseUrl) {
  const safeHref = validateSafePreviewUrl(url, allowedBaseUrl);
  if (!safeHref) {
    return false;
  }
  if (typeof process !== "undefined" && (process.env.VITEST || process.env.CI)) {
    return false;
  }
  return new Promise((resolve2) => {
    try {
      if (process.platform === "darwin") {
        execFile("open", [safeHref], (err) => resolve2(!err));
      } else if (process.platform === "win32") {
        execFile("rundll32.exe", ["url.dll,FileProtocolHandler", safeHref], (err) => resolve2(!err));
      } else {
        execFile("xdg-open", [safeHref], (err) => resolve2(!err));
      }
    } catch {
      resolve2(false);
    }
  });
}
var ClaudePluginStdioServer = class {
  constructor(input = process.stdin, output = process.stdout, options = {}) {
    this.input = input;
    this.output = output;
    this.options = options;
    this.rl = readline.createInterface({
      input: this.input,
      output: this.output,
      terminal: false
    });
  }
  input;
  output;
  options;
  rl;
  clientSupportsElicitation = false;
  seq = 0;
  pending = /* @__PURE__ */ new Map();
  start() {
    this.rl.on("line", (line) => {
      void this.handleLine(line);
    });
  }
  async handleLine(line) {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const parsed = JSON.parse(trimmed);
      if (typeof parsed.method !== "string" && (typeof parsed.id === "string" || typeof parsed.id === "number") && this.pending.has(parsed.id)) {
        const entry = this.pending.get(parsed.id);
        this.pending.delete(parsed.id);
        clearTimeout(entry.timer);
        entry.resolve(parsed);
        return;
      }
      const response = await this.handleRequest(parsed);
      if (response) {
        this.output.write(JSON.stringify(response) + "\n");
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Invalid JSON";
      this.output.write(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: `Parse error: ${msg}` }
        }) + "\n"
      );
    }
  }
  async requestElicitation(message, requestedSchema) {
    if (this.options.elicitor) {
      return this.options.elicitor({ message, requestedSchema });
    }
    if (!this.clientSupportsElicitation) {
      return null;
    }
    const id = `claude-elicit-${++this.seq}`;
    return new Promise((resolve2) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        resolve2(null);
      }, 12e4);
      this.pending.set(id, {
        resolve: (res) => {
          if (res.error || !res.result || typeof res.result !== "object") {
            resolve2(null);
            return;
          }
          resolve2(res.result);
        },
        timer
      });
      this.output.write(
        JSON.stringify({
          jsonrpc: "2.0",
          id,
          method: "elicitation/create",
          params: { message, requestedSchema }
        }) + "\n"
      );
    });
  }
  async handleRequest(req) {
    if (req.id === void 0) {
      if (req.method === "notifications/initialized") {
        return null;
      }
      return null;
    }
    const baseUrl = (this.options.baseUrl || process.env.CODEPDF_BASE_URL || "https://codepdf.dev").replace(/\/+$/, "");
    const shareApiKey = this.options.shareApiKey || process.env.CODEPDF_SHARE_API_KEY || process.env.CODEPDF_API_KEY;
    const fetchImpl = this.options.fetchImpl ?? fetch;
    const openBrowser = this.options.openBrowserFn ?? ((u) => openBrowserSafely(u, baseUrl));
    try {
      if (req.method === "initialize") {
        const caps = req.params?.capabilities || {};
        this.clientSupportsElicitation = Boolean(caps.elicitation);
        const requestedVersion = typeof req.params?.protocolVersion === "string" ? req.params.protocolVersion : "2025-06-18";
        const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.includes(
          requestedVersion
        ) ? requestedVersion : "2025-06-18";
        return {
          jsonrpc: "2.0",
          id: req.id,
          result: {
            protocolVersion,
            serverInfo: { name: "codepdf-claude-plugin", version: "1.0.0" },
            capabilities: { tools: {}, resources: {}, prompts: {} }
          }
        };
      }
      if (req.method === "ping") {
        return { jsonrpc: "2.0", id: req.id, result: {} };
      }
      if (req.method === "tools/list") {
        return { jsonrpc: "2.0", id: req.id, result: { tools: CLAUDE_MCP_TOOLS } };
      }
      if (req.method === "resources/list") {
        return {
          jsonrpc: "2.0",
          id: req.id,
          result: {
            resources: [
              {
                uri: WIDGET_URI,
                name: "CodePDF Live Preview & Password Card",
                mimeType: "text/html;profile=mcp-app"
              }
            ]
          }
        };
      }
      if (req.method === "resources/read") {
        const uri = String(req.params?.uri || "");
        if (uri !== WIDGET_URI) {
          return {
            jsonrpc: "2.0",
            id: req.id,
            error: { code: -32602, message: `Unknown resource URI: ${uri}` }
          };
        }
        return {
          jsonrpc: "2.0",
          id: req.id,
          result: {
            contents: [
              {
                uri: WIDGET_URI,
                mimeType: "text/html;profile=mcp-app",
                text: loadWidgetHtml()
              }
            ]
          }
        };
      }
      if (req.method === "prompts/list") {
        return {
          jsonrpc: "2.0",
          id: req.id,
          result: {
            prompts: [
              {
                name: "generate-pdf-with-preview",
                description: "Generate a PDF template + runnable source code, return its encrypted preview link + password, and ask whether to preview or share.",
                arguments: [
                  { name: "library", description: "Target PDF library", required: true },
                  { name: "documentType", description: "Document type (invoice, receipt, certificate, etc.)", required: false }
                ]
              }
            ]
          }
        };
      }
      if (req.method === "prompts/get") {
        const lib = String(req.params?.arguments?.library || "react-pdf-renderer");
        const docType = String(req.params?.arguments?.documentType || "invoice");
        return {
          jsonrpc: "2.0",
          id: req.id,
          result: {
            description: "Create PDF template, JSON Schema, runnable code, and opt-in encrypted preview/share.",
            messages: [
              {
                role: "user",
                content: {
                  type: "text",
                  text: `Use create_template with library="${lib}" and documentType="${docType}". Save the .pdftemplate and generated code, then ask "Do you want to see a preview of the generated PDF or share this template with others?" and call share_template only if I say yes.`
                }
              }
            ]
          }
        };
      }
      if (req.method === "tools/call") {
        const name = String(req.params?.name || "");
        const args = req.params?.arguments || {};
        if (name === "create_template" || name === "edit_template") {
          const out = await generatePluginResponse(
            {
              ...args,
              ...name === "edit_template" ? { existingPdftemplate: args.existingPdftemplate } : {}
            },
            baseUrl,
            fetchImpl,
            shareApiKey
          );
          let openedBrowser = false;
          let shareOut;
          if (args.createPreview === void 0 && (this.options.elicitor || this.clientSupportsElicitation)) {
            const elicit = await this.requestElicitation(
              `Generated "${out.projectName}" (${out.library}). Do you want to see a preview of the generated PDF or share it with others?`,
              {
                type: "object",
                properties: {
                  seePreview: {
                    type: "boolean",
                    title: "Do you want to see a preview of the generated PDF?",
                    default: false
                  },
                  shareWithOthers: {
                    type: "boolean",
                    title: "Create a dedicated encrypted share link for others?",
                    default: false
                  },
                  sharePasscode: {
                    type: "string",
                    minLength: 12,
                    title: "Optional custom share passcode (min 12 chars; leave blank for random)"
                  }
                }
              }
            );
            if (elicit?.action === "accept" && elicit.content) {
              if (elicit.content.seePreview === true) {
                if (!out.previewUrl) {
                  const previewPass = generateSecurePasscode();
                  const previewRecord = await createEncryptedSharePayload(out.project, previewPass, 1);
                  const headers = { "Content-Type": "application/json" };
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
                let customPass;
                if (typeof elicit.content.sharePasscode === "string" && elicit.content.sharePasscode.trim().length > 0) {
                  const trimmed = elicit.content.sharePasscode.trim();
                  if (trimmed.length < MIN_PASSCODE_LEN) {
                    throw new Error(`Passcode must be at least ${MIN_PASSCODE_LEN} characters.`);
                  }
                  customPass = trimmed;
                } else {
                  customPass = generateSecurePasscode();
                }
                const shareRecord = await createEncryptedSharePayload(out.project, customPass, 7);
                const headers = { "Content-Type": "application/json" };
                if (shareApiKey) headers.Authorization = `Bearer ${shareApiKey}`;
                const upload = await uploadShareRecord(fetchImpl, baseUrl, shareRecord, headers);
                const shareUrl = `${baseUrl}/share/${upload.id}`;
                shareOut = {
                  id: upload.id,
                  shareUrl,
                  password: customPass,
                  expiresAt: upload.expiresAt,
                  remoteSynced: upload.remoteSynced,
                  shareInstructions: `Share ${shareUrl} and send the password separately so recipients can open it (the password is not included in the link).`
                };
              }
            }
          }
          const payload = {
            ...out,
            openedBrowser,
            ...shareOut ? { share: shareOut } : {}
          };
          return {
            jsonrpc: "2.0",
            id: req.id,
            result: {
              content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
              structuredContent: payload
            }
          };
        }
        if (name === "share_template") {
          const mode = args.mode === "share" ? "share" : "preview";
          const shouldOpen = typeof args.openBrowser === "boolean" ? args.openBrowser : mode === "preview";
          if (typeof args.previewUrl === "string" && args.previewUrl.trim().length > 0) {
            const previewUrl = args.previewUrl.trim();
            const safePreviewUrl = validateSafePreviewUrl(previewUrl, baseUrl);
            if (!safePreviewUrl) {
              return {
                jsonrpc: "2.0",
                id: req.id,
                result: {
                  isError: true,
                  content: [
                    {
                      type: "text",
                      text: "Invalid previewUrl: expected an allowlisted CodePDF /share/ URL."
                    }
                  ]
                }
              };
            }
            const openedBrowser2 = shouldOpen ? await openBrowser(safePreviewUrl) : false;
            return {
              jsonrpc: "2.0",
              id: req.id,
              result: {
                content: [
                  {
                    type: "text",
                    text: JSON.stringify(
                      { mode, previewUrl: safePreviewUrl, shareUrl: safePreviewUrl, openedBrowser: openedBrowser2 },
                      null,
                      2
                    )
                  }
                ],
                structuredContent: {
                  mode,
                  previewUrl: safePreviewUrl,
                  shareUrl: safePreviewUrl,
                  openedBrowser: openedBrowser2
                }
              }
            };
          }
          const project = args.project || buildProjectAst({});
          let password;
          if (typeof args.passcode === "string" && args.passcode.trim().length > 0) {
            const trimmed = args.passcode.trim();
            if (trimmed.length < MIN_PASSCODE_LEN) {
              throw new Error(`Passcode must be at least ${MIN_PASSCODE_LEN} characters.`);
            }
            password = trimmed;
          } else {
            password = generateSecurePasscode();
          }
          const ttlDays = typeof args.ttlDays === "number" ? Math.max(1, Math.min(mode === "share" ? 30 : 7, args.ttlDays)) : mode === "share" ? 7 : 1;
          const record = await createEncryptedSharePayload(project, password, ttlDays);
          const headers = { "Content-Type": "application/json" };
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
            shareInstructions: `Open ${safeUrl} and share/enter the password separately to unlock (the password is not included in the link).`
          };
          return {
            jsonrpc: "2.0",
            id: req.id,
            result: {
              content: [{ type: "text", text: JSON.stringify(shareOut, null, 2) }],
              structuredContent: shareOut
            }
          };
        }
        return {
          jsonrpc: "2.0",
          id: req.id,
          result: {
            isError: true,
            content: [{ type: "text", text: `Unknown tool: ${name}` }]
          }
        };
      }
      return {
        jsonrpc: "2.0",
        id: req.id,
        error: { code: -32601, message: `Method not found: ${req.method}` }
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id: req.id,
        error: {
          code: -32603,
          message: err instanceof Error ? err.message : "Internal server error"
        }
      };
    }
  }
};
var isEntryPoint = typeof process !== "undefined" && Array.isArray(process.argv) && process.argv[1] && (process.argv[1].endsWith("stdio.mjs") || process.argv[1].endsWith("stdio.ts"));
if (isEntryPoint && !process.env.VITEST) {
  const server = new ClaudePluginStdioServer();
  server.start();
}
export {
  ClaudePluginStdioServer,
  openBrowserSafely,
  validateSafePreviewUrl
};
