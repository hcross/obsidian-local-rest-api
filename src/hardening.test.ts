/**
 * Regression suite for the fork's security hardening.
 *
 * One section per control of the compliance baseline (commit e11c04d), so that a
 * merge from upstream cannot quietly drop one: the hardening lives in files upstream
 * rewrites constantly, and a lost hunk typechecks, lints and passes every other test.
 * Run this file first after any upstream sync.
 *
 *   - A plain `test` pins behavior that exists today.
 *   - `test.failing` pins a KNOWN GAP: it passes while the gap exists and turns red the
 *     moment the gap is fixed, which is the cue to delete the `.failing` marker.
 *   - `test.todo` names a control that cannot be exercised from here yet.
 *
 * Controls covered: CORS allowlist and security headers (#4), request-size cap (#5),
 * MCP command allowlist (#6, in mcpHandler.test.ts), audit log M-04, TLS key file M-02
 * (todo), regexp ReDoS guard C-01, error sanitization M-03, failed-authentication
 * throttle H-04, authorization header name L-01 (todo), request correlation ID L-02,
 * search bounds C-02, certificate hardening M-01.
 */
import { createHash } from "crypto";
import http from "http";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import forge from "node-forge";
import request from "supertest";

import { generateCryptoSettings } from "./certificates";

// Same stand-in as requestHandler.test.ts: the MCP SDK bundles ESM-only zod.
jest.mock("./mcpHandler", () => ({
  McpHandler: jest.fn().mockImplementation(() => ({
    handleRequest: jest.fn(),
    isSessionlessRequest: jest.fn().mockResolvedValue(false),
    registerTool: jest.fn().mockReturnValue(jest.fn()),
    registerToolDefinition: jest.fn().mockReturnValue(jest.fn()),
    registerResource: jest.fn().mockReturnValue(jest.fn()),
    registerResourceTemplate: jest.fn().mockReturnValue(jest.fn()),
    registerPrompt: jest.fn().mockReturnValue(jest.fn()),
    close: jest.fn(),
  })),
}));

import RequestHandler from "./requestHandler";
import { AuditLogger } from "./auditLogger";
import { sanitizeError } from "./errorUtils";
import { VaultOperations } from "./vaultOperations";
import { MaximumRequestSize, AuthenticationFailureLimit } from "./constants";
import { LocalRestApiSettings } from "./types";
import {
  App,
  CachedMetadata,
  Command,
  PluginManifest,
  TFile,
} from "../mocks/obsidian";

const API_KEY = "my api key";
const PLUGIN_ID = "obsidian-local-rest-api";
const ALLOWED_ORIGINS = ["app://obsidian.md", "capacitor://localhost", "http://localhost"];
const AUTH = { Authorization: `Bearer ${API_KEY}` };
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function mockSettings(): LocalRestApiSettings {
  return {
    apiKey: API_KEY,
    crypto: { cert: "cert", privateKey: "privateKey", publicKey: "publicKey" },
    port: 1,
    insecurePort: 2,
    enableInsecureServer: false,
  };
}

/** Restore an environment variable, deleting it when it was unset (assigning
 *  `undefined` would store the string "undefined"). */
function restoreEnv(name: string, previous: string | undefined): void {
  if (previous === undefined) delete process.env[name];
  else process.env[name] = previous;
}

describe("fork hardening — HTTP surface", () => {
  let app: App;
  let handler: RequestHandler;
  let server: http.Server;
  let vaultDir: string;

  /**
   * (Re)build the handler under test. The audit logger reads its switch when it is
   * constructed and writes asynchronously after each response, so it is off unless a
   * test reads the log: a write still in flight when the temp directory is removed
   * would otherwise surface as an unhandled rejection in whichever test runs next.
   */
  function build(opts: { audit: boolean }): void {
    server?.close();
    handler?.dispose();
    const previous = process.env.OBSIDIAN_AUDIT_LOG;
    if (opts.audit) delete process.env.OBSIDIAN_AUDIT_LOG;
    else process.env.OBSIDIAN_AUDIT_LOG = "false";
    try {
      const manifest = new PluginManifest();
      manifest.id = PLUGIN_ID;
      // @ts-ignore: the mock App does not match Obsidian's interface exactly
      handler = new RequestHandler(app, manifest, mockSettings());
    } finally {
      restoreEnv("OBSIDIAN_AUDIT_LOG", previous);
    }
    handler.setupRouter();
    server = http.createServer(handler.api);
  }

  beforeEach(() => {
    vaultDir = fs.mkdtempSync(path.join(os.tmpdir(), "olra-hardening-"));
    app = new App();
    (app.vault.adapter as unknown as { basePath: string }).basePath = vaultDir;
    build({ audit: false });
  });

  afterEach(() => {
    server.close();
    handler.dispose();
    fs.rmSync(vaultDir, { recursive: true, force: true });
  });

  /** Where the audit log lives: the plugin's own folder under the configuration directory. */
  function auditLogFile(): string {
    return path.join(vaultDir, ".obsidian", "plugins", PLUGIN_ID, ".local-rest-api-audit.log");
  }

  async function auditLines(expected: number): Promise<Record<string, unknown>[]> {
    const file = auditLogFile();
    // The entry is written when the response finishes, a moment after the client sees it.
    for (let i = 0; i < 50; i++) {
      if (fs.existsSync(file)) {
        const lines = fs.readFileSync(file, "utf8").split("\n").filter(Boolean);
        if (lines.length >= expected) return lines.map((l) => JSON.parse(l));
      }
      await new Promise((r) => setTimeout(r, 20));
    }
    return [];
  }

  // ---- CORS allowlist (#4) ---------------------------------------------------

  describe("CORS origin allowlist (#4)", () => {
    test.each(ALLOWED_ORIGINS)("echoes the allowed origin %s", async (origin) => {
      const res = await request(server).get("/").set("Origin", origin).expect(200);
      expect(res.headers["access-control-allow-origin"]).toBe(origin);
    });

    test("never answers with a wildcard origin", async () => {
      const res = await request(server).get("/").set("Origin", "https://evil.example");
      expect(res.headers["access-control-allow-origin"]).toBeUndefined();
      const noOrigin = await request(server).get("/");
      expect(noOrigin.headers["access-control-allow-origin"]).not.toBe("*");
    });

    test("a preflight from a foreign origin is not granted", async () => {
      const res = await request(server)
        .options("/vault/")
        .set("Origin", "https://evil.example")
        .set("Access-Control-Request-Method", "PUT");
      expect(res.headers["access-control-allow-origin"]).toBeUndefined();
    });

    test("a different port on localhost is a different origin", async () => {
      const res = await request(server).get("/").set("Origin", "http://localhost:3000");
      expect(res.headers["access-control-allow-origin"]).toBeUndefined();
    });
  });

  // ---- Security headers (#4) -------------------------------------------------

  describe("security response headers (#4)", () => {
    test.each([
      ["authenticated 200", () => request(server).get("/vault/").set(AUTH)],
      ["unauthenticated 401", () => request(server).get("/vault/")],
    ])("are set on a %s", async (_label, send) => {
      const res = await send();
      expect(res.headers["x-content-type-options"]).toBe("nosniff");
      expect(res.headers["x-frame-options"]).toBe("DENY");
      expect(res.headers["referrer-policy"]).toBe("no-referrer");
      expect(res.headers["content-security-policy"]).toBe("default-src 'none'");
    });

    test("Strict-Transport-Security is not sent over plain HTTP", async () => {
      const res = await request(server).get("/");
      expect(res.headers["strict-transport-security"]).toBeUndefined();
    });
  });

  // ---- Request-size cap (#5) -------------------------------------------------

  describe("request-size cap (#5)", () => {
    const configured = process.env.OBSIDIAN_MAX_REQUEST_SIZE;

    test("defaults to 10 MB", () => {
      if (configured !== undefined) return; // an operator override is in effect
      expect(MaximumRequestSize).toBe("10mb");
    });

    const oversizedPut = () =>
      request(server)
        .put("/vault/big.md")
        .set(AUTH)
        .set("Content-Type", "text/markdown")
        .send(Buffer.alloc(11 * 1024 * 1024, "a"));

    test("a body above the cap is refused and never reaches the vault", async () => {
      if (configured !== undefined) return;
      // Silence the stack the error handler logs for every refused request.
      const log = jest.spyOn(console, "error").mockImplementation(() => undefined);
      try {
        const res = await oversizedPut();
        expect(res.status).toBeGreaterThanOrEqual(400);
        expect(app.vault.adapter._write).toBeUndefined();
      } finally {
        log.mockRestore();
      }
    });

    test("the refusal is a 413, not a 500", async () => {
      if (configured !== undefined) return;
      const log = jest.spyOn(console, "error").mockImplementation(() => undefined);
      try {
        expect((await oversizedPut()).status).toBe(413);
      } finally {
        log.mockRestore();
      }
    });
  });

  // ---- Failed-authentication throttle (H-04) ---------------------------------

  describe("failed-authentication throttle (H-04)", () => {
    test("refuses with 429 and Retry-After once the limit of bad keys is spent", async () => {
      for (let i = 0; i < AuthenticationFailureLimit; i++) {
        await request(server)
          .get("/vault/")
          .set("Authorization", "Bearer wrong")
          .expect(401);
      }
      const res = await request(server)
        .get("/vault/")
        .set("Authorization", "Bearer wrong")
        .expect(429);
      expect(Number(res.headers["retry-after"])).toBeGreaterThanOrEqual(1);
    });

    test("a request carrying the right key is never refused by the throttle", async () => {
      for (let i = 0; i < AuthenticationFailureLimit + 2; i++) {
        await request(server).get("/vault/").set("Authorization", "Bearer wrong");
      }
      await request(server).get("/vault/").set(AUTH).expect(200);
    });
  });

  // ---- Request correlation ID (L-02) -----------------------------------------

  describe("request correlation ID (L-02)", () => {
    test("every response, including a rejected one, carries a UUID v4", async () => {
      const ok = await request(server).get("/vault/").set(AUTH);
      const rejected = await request(server).get("/vault/");
      expect(ok.headers["x-request-id"]).toMatch(UUID_V4);
      expect(rejected.headers["x-request-id"]).toMatch(UUID_V4);
    });

    test("a client-supplied UUID v4 is echoed back", async () => {
      const id = "3f2b8c1e-5d4a-4e9b-8a7c-1b2c3d4e5f60";
      const res = await request(server).get("/vault/").set(AUTH).set("X-Request-ID", id);
      expect(res.headers["x-request-id"]).toBe(id);
    });

    test("a client-supplied value that is not a UUID is replaced, not echoed", async () => {
      const res = await request(server)
        .get("/vault/")
        .set(AUTH)
        .set("X-Request-ID", "not-a-uuid\\injected");
      expect(res.headers["x-request-id"]).toMatch(UUID_V4);
    });

    describe("with the audit log enabled", () => {
      beforeEach(() => build({ audit: true }));

      // The audit middleware runs after L-02, so the log and the response agree and an
      // unauthenticated caller cannot write an arbitrary string into the log as an ID.
      test("the audit log records the same ID the response carries", async () => {
        const res = await request(server)
          .get("/vault/")
          .set(AUTH)
          .set("X-Request-ID", "not-a-uuid");
        const [entry] = await auditLines(1);
        expect(entry.requestId).toBe(res.headers["x-request-id"]);
      });
    });
  });

  // ---- Audit log (M-04) ------------------------------------------------------

  describe("audit log (M-04)", () => {
    beforeEach(() => build({ audit: true }));

    test("records an authenticated request with a hashed token, never the key", async () => {
      await request(server).get("/vault/").set(AUTH).expect(200);
      const [entry] = await auditLines(1);
      expect(entry).toMatchObject({ method: "GET", path: "/vault/", status: 200 });
      const expectedHash = createHash("sha256").update(API_KEY).digest("hex").substring(0, 16);
      expect(entry.tokenHash).toBe(expectedHash);
      const raw = fs.readFileSync(auditLogFile(), "utf8");
      expect(raw).not.toContain(API_KEY);
    });

    test("records a rejected request too, with an empty token hash", async () => {
      await request(server).get("/vault/").expect(401);
      const [entry] = await auditLines(1);
      expect(entry).toMatchObject({ method: "GET", status: 401, tokenHash: "" });
    });

    test("the log sits under the configuration directory, which the API refuses to serve", async () => {
      await request(server).get("/vault/").set(AUTH).expect(200);
      await auditLines(1);
      expect(fs.existsSync(path.join(vaultDir, ".local-rest-api-audit.log"))).toBe(false);
      const res = await request(server)
        .get(`/vault/.obsidian/plugins/${PLUGIN_ID}/.local-rest-api-audit.log`)
        .set(AUTH);
      expect(res.status).toBeGreaterThanOrEqual(400);
      expect(res.text).not.toContain('"requestId"');
    });
  });

  // ---- Command execution over REST (#6) --------------------------------------

  describe("command execution (#6)", () => {
    // KNOWN GAP: the OBSIDIAN_ALLOWED_COMMANDS allowlist protects the MCP tool only
    // (see mcpHandler.test.ts); the REST route runs any command for any API-key holder.
    test.failing("POST /commands/{id}/ is refused when the allowlist is unset", async () => {
      const cmd = new Command();
      cmd.id = "app:reload";
      cmd.name = "Reload app";
      app.commands.commands = { [cmd.id]: cmd };
      const previous = process.env.OBSIDIAN_ALLOWED_COMMANDS;
      delete process.env.OBSIDIAN_ALLOWED_COMMANDS;
      try {
        const res = await request(server).post("/commands/app:reload/").set(AUTH);
        expect(res.status).toBeGreaterThanOrEqual(400);
      } finally {
        restoreEnv("OBSIDIAN_ALLOWED_COMMANDS", previous);
      }
    });
  });

  // ---- Search bounds (C-02) --------------------------------------------------

  describe("search bounds (C-02)", () => {
    function seedMarkdownFiles(count: number): void {
      const files: TFile[] = [];
      for (let i = 0; i < count; i++) {
        const f = new TFile();
        f.path = `n${i}.md`;
        files.push(f);
      }
      app.vault._markdownFiles = files;
      app.vault._cachedRead = "x";
      const cache = new CachedMetadata();
      app.metadataCache.getFileCache = () => cache;
    }

    test("a JsonLogic search stops at 500 files and says so in a header", async () => {
      seedMarkdownFiles(501);
      const res = await request(server)
        .post("/search/")
        .set(AUTH)
        .set("Content-Type", "application/vnd.olrapi.jsonlogic+json")
        .send({ var: "path" })
        .expect(200);
      expect(res.body).toHaveLength(500);
      expect(res.headers["x-obsidian-search-truncated"]).toBe("true");
    });

    test("a search within the limit is complete and carries no truncation header", async () => {
      seedMarkdownFiles(3);
      const res = await request(server)
        .post("/search/")
        .set(AUTH)
        .set("Content-Type", "application/vnd.olrapi.jsonlogic+json")
        .send({ var: "path" })
        .expect(200);
      expect(res.body).toHaveLength(3);
      expect(res.headers["x-obsidian-search-truncated"]).toBeUndefined();
    });

    test("a search stops once the time budget is spent", async () => {
      let now = 0;
      const clock = jest.spyOn(Date, "now").mockImplementation(() => now);
      try {
        seedMarkdownFiles(5);
        // Reading each file's metadata costs far more than the budget.
        const cache = new CachedMetadata();
        app.metadataCache.getFileCache = () => {
          now += 60_000;
          return cache;
        };
        const ops = new VaultOperations(app, {} as LocalRestApiSettings);
        const { results, truncated } = await ops.searchJsonLogic({ var: "path" });
        expect(truncated).toBe(true);
        expect(results.length).toBeLessThan(5);
      } finally {
        clock.mockRestore();
      }
    });
  });

  // ---- regexp ReDoS guard (C-01) ---------------------------------------------

  describe("regexp operator (C-01)", () => {
    beforeEach(() => {
      const f = new TFile();
      f.path = "note.md";
      app.vault._markdownFiles = [f];
      app.vault._cachedRead = "hello world";
      const cache = new CachedMetadata();
      app.metadataCache.getFileCache = () => cache;
    });

    const search = (pattern: string) =>
      request(server)
        .post("/search/")
        .set(AUTH)
        .set("Content-Type", "application/vnd.olrapi.jsonlogic+json")
        .send({ regexp: [pattern, { var: "content" }] });

    test("a well-behaved pattern still matches", async () => {
      const res = await search("^hello").expect(200);
      expect(res.body.map((r: { filename: string }) => r.filename)).toEqual(["note.md"]);
    });

    test("a classic nested-quantifier pattern is refused", async () => {
      await search("(a+)+$").expect(400);
    });

    test("a pattern over 500 characters is refused", async () => {
      await search("a".repeat(501)).expect(400);
    });

    // KNOWN GAP: safe-regex2 is a heuristic and calls these safe, yet each backtracks
    // exponentially. The 10 s budget is only checked between files, so it cannot
    // interrupt a single regex. Not exercised: it would hang the suite.
    test.todo("an alternation with overlapping branches, e.g. ^(a|a)+$, is refused or contained");
  });
});

describe("fork hardening — units", () => {
  // ---- Error sanitization (M-03) ---------------------------------------------

  describe("sanitizeError (M-03)", () => {
    const debug = process.env.OBSIDIAN_DEBUG;
    afterEach(() => restoreEnv("OBSIDIAN_DEBUG", debug));

    test("maps known filesystem error codes to a generic description", () => {
      const err = Object.assign(new Error("ENOENT: no such file '/Users/bob/vault/a.md'"), {
        code: "ENOENT",
      });
      const out = sanitizeError(err, "read file");
      expect(out).toBe("read file: file or directory not found");
      expect(out).not.toContain("bob");
    });

    test("strips absolute Unix paths from other messages", () => {
      const out = sanitizeError(new Error("failed at /Users/bob/vault/a.md today"), "write");
      expect(out).not.toContain("/Users/bob");
    });

    test("forwards the raw message only under OBSIDIAN_DEBUG=true", () => {
      process.env.OBSIDIAN_DEBUG = "true";
      expect(sanitizeError(new Error("see /Users/bob/x"), "op")).toContain("/Users/bob/x");
    });

    test("copes with a thrown value that is not an Error", () => {
      expect(sanitizeError(undefined, "op")).toContain("op");
      expect(sanitizeError("plain string", "op")).toContain("plain string");
    });

    // KNOWN GAP: the path pattern is Unix-only.
    test.failing("strips Windows paths too", () => {
      const out = sanitizeError(new Error("EPERM C:\\Users\\bob\\vault\\a.md"), "write");
      expect(out).not.toContain("Users");
    });
  });

  // ---- Audit logger internals (M-04) -----------------------------------------

  describe("AuditLogger (M-04)", () => {
    let dir: string;
    const prev = {
      max: process.env.OBSIDIAN_AUDIT_MAX_ENTRIES,
      enabled: process.env.OBSIDIAN_AUDIT_LOG,
    };
    const entry = (n: number) => ({
      ts: new Date().toISOString(),
      requestId: `r${n}`,
      method: "GET",
      path: "/",
      status: 200,
      tokenHash: "",
      durationMs: 1,
    });

    beforeEach(() => {
      dir = fs.mkdtempSync(path.join(os.tmpdir(), "olra-audit-"));
    });
    afterEach(() => {
      restoreEnv("OBSIDIAN_AUDIT_MAX_ENTRIES", prev.max);
      restoreEnv("OBSIDIAN_AUDIT_LOG", prev.enabled);
      fs.rmSync(dir, { recursive: true, force: true });
    });

    test("hashToken is a short digest that does not contain the token", () => {
      const hash = new AuditLogger(dir).hashToken("super-secret-token");
      expect(hash).toMatch(/^[0-9a-f]{16}$/);
      expect(hash).not.toContain("secret");
    });

    test("writes one JSON object per line with owner-only permissions", async () => {
      const logger = new AuditLogger(dir);
      await logger.log(entry(1));
      await logger.log(entry(2));
      const file = path.join(dir, ".local-rest-api-audit.log");
      expect(fs.readFileSync(file, "utf8").trim().split("\n")).toHaveLength(2);
      expect(fs.statSync(file).mode & 0o777).toBe(0o600);
    });

    test("rotates the file once OBSIDIAN_AUDIT_MAX_ENTRIES lines are written", async () => {
      process.env.OBSIDIAN_AUDIT_MAX_ENTRIES = "2";
      const logger = new AuditLogger(dir);
      await logger.log(entry(1));
      await logger.log(entry(2));
      const names = fs.readdirSync(dir);
      expect(names.some((n) => n.endsWith(".bak"))).toBe(true);
      expect(names).not.toContain(".local-rest-api-audit.log");
    });

    test("keeps only the newest OBSIDIAN_AUDIT_MAX_BACKUPS rotated files", async () => {
      process.env.OBSIDIAN_AUDIT_MAX_ENTRIES = "1";
      process.env.OBSIDIAN_AUDIT_MAX_BACKUPS = "2";
      let tick = 1_700_000_000_000;
      const clock = jest.spyOn(Date, "now").mockImplementation(() => (tick += 1000));
      try {
        const logger = new AuditLogger(dir);
        for (let i = 0; i < 6; i++) await logger.log(entry(i));
        const backups = fs.readdirSync(dir).filter((n) => n.endsWith(".bak")).sort();
        expect(backups).toHaveLength(2);
        // The survivors are the two newest rotations.
        expect(backups[0]).toContain(String(1_700_000_000_000 + 5000));
        expect(backups[1]).toContain(String(1_700_000_000_000 + 6000 + 0));
      } finally {
        clock.mockRestore();
        delete process.env.OBSIDIAN_AUDIT_MAX_BACKUPS;
      }
    });

    test("caps the recorded path so a caller cannot bloat the log", async () => {
      const logger = new AuditLogger(dir);
      await logger.log({ ...entry(1), path: "/" + "a".repeat(5000) });
      const line = JSON.parse(
        fs.readFileSync(path.join(dir, ".local-rest-api-audit.log"), "utf8").trim(),
      );
      expect(line.path.length).toBeLessThanOrEqual(257);
      expect(line.path.endsWith("…")).toBe(true);
    });

    test("a write that fails never rejects, and is reported only once", async () => {
      // A path that is a file cannot be a directory, so every write fails.
      const blocker = path.join(dir, "blocker");
      fs.writeFileSync(blocker, "x");
      const error = jest.spyOn(console, "error").mockImplementation(() => undefined);
      try {
        const logger = new AuditLogger(path.join(blocker, "logs"));
        await expect(logger.log(entry(1))).resolves.toBeUndefined();
        await expect(logger.log(entry(2))).resolves.toBeUndefined();
        expect(error).toHaveBeenCalledTimes(1);
      } finally {
        error.mockRestore();
      }
    });

    test("an empty directory (no desktop vault path) disables logging", async () => {
      // A relative log path would land in the process's working directory.
      const stray = path.resolve(".local-rest-api-audit.log");
      const sizeBefore = fs.existsSync(stray) ? fs.statSync(stray).size : -1;
      const logger = new AuditLogger("");
      await expect(logger.log(entry(1))).resolves.toBeUndefined();
      expect(fs.existsSync(stray) ? fs.statSync(stray).size : -1).toBe(sizeBefore);
    });

    test("writes nothing when OBSIDIAN_AUDIT_LOG=false", async () => {
      process.env.OBSIDIAN_AUDIT_LOG = "false";
      await new AuditLogger(dir).log(entry(1));
      expect(fs.readdirSync(dir)).toEqual([]);
    });
  });

  // ---- Certificate hardening (M-01) ------------------------------------------

  describe("certificate generation (M-01)", () => {
    // 1024-bit keys keep key generation fast; the certificate shape does not depend on size.
    const generate = () => generateCryptoSettings({ keySize: 1024 });
    const leafOf = (c: { cert: string }) => forge.pki.certificateFromPem(c.cert);

    test("the leaf is not a CA and may only be used to serve TLS", () => {
      const leaf = leafOf(generate());
      const basic = leaf.getExtension("basicConstraints") as { cA?: boolean } | null;
      expect(basic?.cA ?? false).toBe(false);
      const eku = leaf.getExtension("extKeyUsage") as Record<string, unknown>;
      expect(eku.serverAuth).toBe(true);
      expect(eku.codeSigning).toBeFalsy();
      expect(eku.emailProtection).toBeFalsy();
      expect(eku.timeStamping).toBeFalsy();
    });

    test("serial numbers are random, not sequential or repeated", () => {
      const a = leafOf(generate()).serialNumber;
      const b = leafOf(generate()).serialNumber;
      expect(a).toMatch(/^[0-9a-f]+$/);
      expect(a).not.toBe(b);
    });

    test("the leaf's subject alternative names include DNS localhost", () => {
      const leaf = leafOf(generate());
      const san = leaf.getExtension("subjectAltName") as {
        altNames: { type: number; value?: string }[];
      };
      expect(san.altNames).toContainEqual({ type: 2, value: "localhost" });
    });
  });

  // ---- Not exercisable from here ---------------------------------------------

  test.todo(
    "M-02: certs/key.pem is created with mode 0600 in a 0700 directory, also after renewal " +
      "(needs the plugin class under test; see main.ts persistPrivateKey)",
  );
  test.todo(
    "L-01: an authorizationHeaderName with invalid characters falls back to the default " +
      "(needs the plugin class under test; see main.ts onload)",
  );
  // #6 (MCP command_execute allowlist: refused ID, per-call read, fail-secure) is covered in
  // mcpHandler.test.ts, where the MCP server harness lives.
});
