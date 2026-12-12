---
name: pdf-template-generator
description: Use when the user asks to create, edit, preview, or share a PDF document, .pdftemplate, JSON Schema, or PDF generator code in Claude across 23 libraries in 8 runtimes.
---

# CodePDF 3-Tool PDF Template, Schema, Code & Share Workflow

Use CodePDF's 3 focused MCP tools (`create_template`, `edit_template`, `share_template`):

1. **Create (`create_template`):** Inspect the current project codebase first (TS vs. JS, ESM vs. CommonJS, manifests, framework, **where the PDF executes** — `browser`/`'use client'` vs `node-server`/Next.js Route Handler vs `serverless-edge`/Workers/Lambda — existing PDF helpers/libraries, domain models/types, brand styling, and test setup) and pass `techStack` (including `framework` & `environment`) + `projectContext` so CodePDF selects a compatible library (e.g. `pdf-lib` for Next.js client-side/Edge, `@react-pdf/renderer` for Next.js Route Handlers with `serverExternalPackages`) and surfaces library caveats. Separate static content from dynamic `{{var}}` fields/tables, call `create_template` in ONE call (`layoutMode: "flow"`), structure code into **one file kept in the same folder as `.pdftemplate`** (`codeStructure: "file"`, default) or **one dedicated template folder** (`codeStructure: "folder"`), and place any PDF tests in a **separate folder** (`projectLayout.testsFolder`, default `<testDir>/pdf` or `tests/pdf`, never inside the template folder). Save BOTH `.pdftemplate` (decoded from `pdftemplateFile.contentBase64` → `pdftemplateFile.suggestedPath`) and generated `code` (`codeFile.suggestedPath`) in remote HTTP mode; local stdio saves both automatically.
2. **Edit (`edit_template`):** Check for an existing `*.pdftemplate` first (**Path A**) and patch incrementally (use `inspectOnly: true` to decrypt and inspect component IDs first if needed), keeping code aligned with `projectContext`. If NO `.pdftemplate` exists yet but existing PDF generation code exists (**Path B**), read the code, extract its structure + merge edits, and pass `sourceMode: "from_existing_code"`, `sourceCodePath`, and `projectContext` to bootstrap a canonical `.pdftemplate` and updated code in the same folder (or dedicated template folder). Keep any PDF tests strictly in the separate `projectLayout.testsFolder`.
3. **Opt-In Preview & Share (`share_template`):** Never upload automatically. After presenting `installCommand`, the `jsonSchema`/fields summary, and saved paths, ask:
   - *"Do you want to see a preview of the generated PDF?"* → **only if yes**, call `share_template` (`mode: "preview"`) and share `previewUrl` + separate `password`.
   - *"Would you like to share this template with others?"* → **only if yes**, call `share_template` (`mode: "share"`).
