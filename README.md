# CodePDF Plugin for Claude (Claude Code, Claude Desktop & claude.ai)

Generates production PDF code across CodePDF's 23 supported libraries, encrypts the visual template client-side with zero-knowledge **AES-GCM + PBKDF2-SHA256**, publishes a **Live PDF Preview URL** along with its **Decryption Password**, and supports interactive **"See PDF preview?"** + **"Share with others?"** follow-up workflows.

## Glama MCP Server Listing & Inspector

View this plugin on [Glama MCP Servers](https://glama.ai/mcp/servers/codepdflabs/codepdf-claude-plugin) (and the hosted remote connector at [Glama Connectors](https://glama.ai/mcp/connectors/dev.codepdf/codepdf)) to:
- Browse the server's tools and check its quality score
- Test the server online using [MCP Inspector](https://glama.ai/mcp/inspector) before installing it locally

## Folder Contents

- `.claude-plugin/plugin.json` — Claude Code plugin manifest (`codepdf`)
- `.mcp.json` — Plugin MCP configuration launching `dist/stdio.mjs`
- `skills/pdf-template-generator/SKILL.md` — Claude Skill enforcing preview & share follow-up prompts
- `commands/generate-pdf.md` — `/codepdf:generate-pdf` slash command
- `src/stdio.ts` — Local stdio MCP server (Tools, MCP Apps Resources, Prompts, `elicitation/create`)
- `src/worker.ts` — Cloudflare Worker remote Streamable HTTP MCP endpoint (`/mcp`)
- `src/generator.ts` — Template builder & 23-library codegen bridge (`CODEPDF_BASE_URL/api/mcp`)
- `src/crypto.ts` — Browser-compatible `CODEPDF1` double encryption + password generator (`Craft-XXXX-XXXX`)
- `widget/codepdf-preview.html` — MCP Apps interactive HTML card with preview URL, password reveal/copy, and code viewer

---

## Option A: Claude Code Plugin (Local + Interactive Browser Open)

```bash
cd claude-plugin
npm install
npm run build:stdio
```

Load as a Claude Code plugin or add via CLI:

```bash
# Run Claude Code with this plugin loaded locally
claude --plugin-dir ./claude-plugin

# Or register the compiled stdio MCP server in user scope
claude mcp add --transport stdio codepdf-local -- node /ABS/PATH/TO/codepdf/claude-plugin/dist/stdio.mjs
```

When using stdio in Claude Code / Claude Desktop:
1. Run `/codepdf:generate-pdf SaaS invoice in react-pdf-renderer` (or ask naturally).
2. Claude returns the generated code, install command, **Live Preview URL**, and **Decryption Password**.
3. If your client supports MCP `elicitation/create`, a prompt asks whether to open the browser preview and whether to create a separate team share link. Otherwise Claude asks directly in chat.

---

## Option B: Remote MCP Server on Cloudflare (claude.ai & Team Claude Code)

Deploy `claude-plugin/` as an isolated Cloudflare Worker:

```bash
cd claude-plugin
npm install
npx wrangler deploy
```

Set optional secrets to protect the remote endpoint:

```bash
npx wrangler secret put PLUGIN_API_KEY
# Also update PLUGIN_REQUIRE_AUTH = "true" in wrangler.toml when enabling auth
npx wrangler secret put CODEPDF_SHARE_API_KEY
```

Then connect Claude:
- **claude.ai**: **Settings -> Connectors -> Add Custom Connector** -> `https://<your-worker>.workers.dev/mcp` (or directly `https://your-site.pages.dev/api/mcp` hosted on your main CodePDF Cloudflare Pages deployment).
- **Claude Code (HTTP transport)**:

```bash
claude mcp add --transport http codepdf https://<your-worker>.workers.dev/mcp
```

---

## Option C: Claude Desktop (`claude_desktop_config.json`)

Add to `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS):

```json
{
  "mcpServers": {
    "codepdf": {
      "command": "node",
      "args": ["/ABS/PATH/TO/codepdf/claude-plugin/dist/stdio.mjs"],
      "env": {
        "CODEPDF_BASE_URL": "https://codepdf.dev"
      }
    }
  }
}
```
