---
description: Create or edit a PDF template, Draft 2020-12 JSON Schema, and runnable source code across 23 libraries via CodePDF's 3-tool MCP.
argument-hint: <document type and optional target library/stack, e.g. "SaaS invoice" or "Edit invoice accent color to teal">
---

Use the `codepdf` MCP server's focused 3-tool workflow for:

`$ARGUMENTS`

- **If creating a new PDF template:** Inspect the current project codebase first (language TS vs. JS, ESM vs. CommonJS, manifests, existing PDF helpers/libraries, domain models/types, and test directory), separate static content from dynamic `{{var}}` fields/tables aligned with project models, and call `create_template` in ONE call with `techStack` + `projectContext`. Structure template code into **one file in the same folder as `.pdftemplate`** (`codeStructure: "file"`, default) or **one dedicated per-template folder** (`codeStructure: "folder"`). Keep any PDF tests strictly in a **separate folder** (`projectLayout.testsFolder`, default `<testDir>/pdf` or `tests/pdf`, never inside the template folder). Save both `.pdftemplate` (decode `pdftemplateFile.contentBase64` → `pdftemplateFile.suggestedPath`) and generated `code` (`codeFile.suggestedPath`) when using remote HTTP MCP (local stdio saves both automatically).
- **If editing an existing PDF:** Check for an existing `*.pdftemplate` file first (**Path A**) and call `edit_template` with incremental updates and `projectContext` (use `inspectOnly: true` if you need exact component IDs). If NO `.pdftemplate` exists yet but existing PDF generation code is present (**Path B**), read that code, extract its structure + merge the user's changes, and call `edit_template` with `sourceMode: "from_existing_code"`, `sourceCodePath`, and `projectContext` to bootstrap a canonical `.pdftemplate` + updated code in the same folder (or dedicated template folder), keeping any PDF tests in `projectLayout.testsFolder`.
- **Never upload automatically:** After presenting `installCommand`, the `jsonSchema` / dynamic fields summary, and saved paths, ask:
  1. *"Do you want to see a preview of the generated PDF?"* — **only if yes**, call `share_template` (`mode: "preview"`) and share `previewUrl` + separate `password`.
  2. *"Would you like to share this template with others?"* — **only if yes**, call `share_template` (`mode: "share"`).
