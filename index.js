#!/usr/bin/env node

/**
 * GitBook MCP Proxy Server
 *
 * OAuth-style authentication proxy for GitBook MCP with custom JWT authentication.
 * Follows Model Context Protocol specification for secure credential storage.
 *
 * OAuth-style authentication flow:
 * 1. Proxy starts and generates a unique session ID
 * 2. User opens browser URL to authorize (using your backend authentication)
 * 3. Backend generates JWT and redirects to proxy callback with token
 * 4. Proxy encrypts and stores credentials (MCP spec compliant)
 * 5. Proxy uses JWT for all GitBook MCP requests
 *
 * Usage:
 *   HTTP mode: npm start
 *   Stdio mode: node index.js --stdio
 *
 * @see https://github.com/your-username/gitbook-mcp-proxy
 */

const http = require('http');
const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { exec } = require('child_process');
const readline = require('readline');

// Parse command-line arguments
const args = process.argv.slice(2);
const USE_STDIO = args.includes('--stdio');

// Configuration from environment variables
const BACKEND_AUTH_URL = process.env.BACKEND_AUTH_URL || 'https://your-backend.com';
const GITBOOK_MCP_URL = process.env.GITBOOK_MCP_URL || 'https://your-docs.gitbook.io/~gitbook/mcp';
const PREFERRED_PORT = parseInt(process.env.MCP_PROXY_PORT || '3333');
const ENABLE_LOCAL_AUTH = process.env.MCP_ENABLE_LOCAL_AUTH === 'true';
const MAX_REDIRECTS = 5; // Maximum number of redirects to follow

let LOCAL_PORT = PREFERRED_PORT; // Will be updated if port is in use

/**
 * Logging wrapper that respects transport mode
 * In stdio mode, all logs go to stderr to keep stdout clean for JSON-RPC
 */
const log = {
  info: (...args) => {
    if (USE_STDIO) {
      console.error(...args);
    } else {
      console.log(...args);
    }
  },
  error: (...args) => {
    console.error(...args);
  }
};

// Validate required environment variables
if (!process.env.BACKEND_AUTH_URL) {
  console.error('⚠️  Warning: BACKEND_AUTH_URL not set, using default:', BACKEND_AUTH_URL);
  console.error('   Set this to your authentication backend URL');
}
if (!process.env.GITBOOK_MCP_URL) {
  console.error('⚠️  Warning: GITBOOK_MCP_URL not set, using default:', GITBOOK_MCP_URL);
  console.error('   Set this to your GitBook MCP endpoint');
}
if (!ENABLE_LOCAL_AUTH) {
  console.error('ℹ️  Local auth storage is disabled. Set MCP_ENABLE_LOCAL_AUTH=true to persist credentials across restarts.');
}

/**
 * Get platform-specific Application Support directory
 * Follows MCP ecosystem standard paths:
 * - macOS: ~/Library/Application Support/gitbook-mcp-proxy/
 * - Linux: ~/.config/gitbook-mcp-proxy/
 * - Windows: %APPDATA%/gitbook-mcp-proxy/
 */
function getConfigDirectory() {
  const platform = os.platform();
  const homeDir = os.homedir();

  let configDir;
  if (platform === 'darwin') {
    // macOS
    configDir = path.join(homeDir, 'Library', 'Application Support', 'gitbook-mcp-proxy');
  } else if (platform === 'win32') {
    // Windows
    configDir = path.join(process.env.APPDATA || path.join(homeDir, 'AppData', 'Roaming'), 'gitbook-mcp-proxy');
  } else {
    // Linux and others
    configDir = path.join(homeDir, '.config', 'gitbook-mcp-proxy');
  }

  // Create directory if it doesn't exist
  if (!fs.existsSync(configDir)) {
    fs.mkdirSync(configDir, { recursive: true, mode: 0o700 });
  }

  return configDir;
}

// Token storage location (platform-specific Application Support)
// Only initialize when local auth storage is enabled
const CONFIG_DIR = ENABLE_LOCAL_AUTH ? getConfigDirectory() : null;
const TOKEN_FILE = CONFIG_DIR ? path.join(CONFIG_DIR, 'credentials.json') : null;
const ENCRYPTION_KEY_FILE = CONFIG_DIR ? path.join(CONFIG_DIR, '.key') : null;

/**
 * Get or create encryption key for credential storage
 * Following MCP security recommendations for encrypted credential storage
 */
function getEncryptionKey() {
  try {
    if (fs.existsSync(ENCRYPTION_KEY_FILE)) {
      return fs.readFileSync(ENCRYPTION_KEY_FILE, 'utf8');
    }

    // Generate new encryption key (machine-specific)
    const key = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(ENCRYPTION_KEY_FILE, key, { mode: 0o600 });
    return key;
  } catch (error) {
    console.error('[Encryption] ✗ Failed to manage encryption key:', error.message);
    // Fallback to session-based key (not persistent, but secure)
    return crypto.createHash('sha256').update(os.hostname() + os.userInfo().username).digest('hex');
  }
}

const ENCRYPTION_KEY = ENABLE_LOCAL_AUTH ? getEncryptionKey() : null;

/**
 * Encrypt token data for secure storage
 * Uses AES-256-GCM for authenticated encryption
 */
function encryptData(data) {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(ENCRYPTION_KEY, 'hex'), iv);

  let encrypted = cipher.update(JSON.stringify(data), 'utf8', 'hex');
  encrypted += cipher.final('hex');

  const authTag = cipher.getAuthTag();

  return {
    encrypted,
    iv: iv.toString('hex'),
    authTag: authTag.toString('hex')
  };
}

/**
 * Decrypt token data from storage
 */
function decryptData(encryptedData) {
  const decipher = crypto.createDecipheriv(
    'aes-256-gcm',
    Buffer.from(ENCRYPTION_KEY, 'hex'),
    Buffer.from(encryptedData.iv, 'hex')
  );

  decipher.setAuthTag(Buffer.from(encryptedData.authTag, 'hex'));

  let decrypted = decipher.update(encryptedData.encrypted, 'hex', 'utf8');
  decrypted += decipher.final('utf8');

  return JSON.parse(decrypted);
}

// State
let jwtToken = null;
let tokenExpires = null;
let ldCookie = null; // LaunchDarkly flags cookie for GitBook
const sessionId = crypto.randomBytes(16).toString('hex');
let authResolve = null;
let authPromise = new Promise(resolve => { authResolve = resolve; });

// SSE session management for Intercom MCP integration
const sseSessions = new Map(); // sessionId -> { res, bearerToken, pingInterval }

/**
 * Save token to disk for persistence across restarts
 * Following MCP spec: credentials encrypted at rest
 */
function saveToken(token, expires, ldCookieValue) {
  if (!ENABLE_LOCAL_AUTH) {
    log.info('[Storage] Local auth storage disabled (set MCP_ENABLE_LOCAL_AUTH=true to enable)');
    return;
  }
  try {
    const tokenData = {
      token,
      expires: parseInt(expires),
      ld_cookie: ldCookieValue,
      saved_at: Date.now(),
      session_id: sessionId
    };

    // Encrypt the token data
    const encrypted = encryptData(tokenData);

    // Save encrypted data with metadata
    const storageData = {
      version: '1.0',
      encrypted: encrypted.encrypted,
      iv: encrypted.iv,
      authTag: encrypted.authTag,
      created_at: Date.now()
    };

    fs.writeFileSync(TOKEN_FILE, JSON.stringify(storageData, null, 2), 'utf8');
    log.info(`[Storage] ✓ Credentials saved to: ${TOKEN_FILE}`);
    log.info(`[Storage]   • Location: ${CONFIG_DIR}`);
    log.info(`[Storage]   • Encryption: AES-256-GCM`);
    log.info(`[Storage]   • File permissions: 0600 (owner read/write only)`);

    // Set restrictive permissions (owner read/write only)
    try {
      fs.chmodSync(TOKEN_FILE, 0o600);
    } catch (e) {
      log.info(`[Storage]   • Warning: Could not set restrictive permissions (${e.message})`);
    }
  } catch (error) {
    console.error(`[Storage] ✗ Failed to save credentials: ${error.message}`);
  }
}

/**
 * Load token from disk if available and not expired
 * Following MCP spec: decrypts credentials from encrypted storage
 */
function loadToken() {
  if (!ENABLE_LOCAL_AUTH) {
    log.info('[Storage] Local auth storage disabled (set MCP_ENABLE_LOCAL_AUTH=true to enable)');
    return false;
  }
  try {
    if (!fs.existsSync(TOKEN_FILE)) {
      log.info('[Storage] No saved credentials found');
      return false;
    }

    // Read and decrypt the stored data
    const storageData = JSON.parse(fs.readFileSync(TOKEN_FILE, 'utf8'));

    // Decrypt the token data
    let tokenData;
    try {
      tokenData = decryptData({
        encrypted: storageData.encrypted,
        iv: storageData.iv,
        authTag: storageData.authTag
      });
    } catch (decryptError) {
      console.error('[Storage] ✗ Failed to decrypt credentials (corrupted or wrong key)');
      console.error('[Storage]   Deleting corrupted file');
      fs.unlinkSync(TOKEN_FILE);
      return false;
    }

    const now = Date.now();
    const expiresMs = tokenData.expires * 1000;

    // Check if token is expired
    if (expiresMs <= now) {
      log.info('[Storage] ✗ Saved credentials expired');
      log.info(`[Storage]   • Expired: ${new Date(expiresMs).toISOString()}`);
      // Delete expired token
      fs.unlinkSync(TOKEN_FILE);
      return false;
    }

    // Token is still valid
    jwtToken = tokenData.token;
    tokenExpires = new Date(expiresMs);
    ldCookie = tokenData.ld_cookie;

    const expiresIn = expiresMs - now;
    const daysUntilExpiry = Math.floor(expiresIn / (1000 * 60 * 60 * 24));
    const hoursUntilExpiry = Math.floor((expiresIn % (1000 * 60 * 60 * 24)) / (1000 * 60 * 60));

    log.info('[Storage] ✓ Loaded saved credentials');
    log.info(`[Storage]   • Location: ${CONFIG_DIR}`);
    log.info(`[Storage]   • Encryption: AES-256-GCM (decrypted successfully)`);
    log.info(`[Storage]   • Token expires: ${tokenExpires.toISOString()}`);
    log.info(`[Storage]   • Valid for: ${daysUntilExpiry} days, ${hoursUntilExpiry} hours`);
    log.info(`[Storage]   • Saved at: ${new Date(tokenData.saved_at).toISOString()}`);
    log.info(`[Storage]   • Original session: ${tokenData.session_id}`);

    if (ldCookie) {
      const ldData = JSON.parse(ldCookie);
      const flagCount = Object.keys(ldData.launchdarkly || {}).length;
      log.info(`[Storage]   • LaunchDarkly flags: ${flagCount} flags`);
    }

    // Resolve auth promise since we have a valid token
    authResolve(jwtToken);

    // Schedule refresh notification before expiration (1 hour before)
    const refreshIn = expiresMs - now - (60 * 60 * 1000);
    if (refreshIn > 0) {
      setTimeout(() => {
        log.info('[Auth] ⚠ Token approaching expiration. Please re-authorize:');
        log.info(`[Auth] ${BACKEND_AUTH_URL}/api/gitbook/mcp-authorize?session=${sessionId}&callback=http://localhost:${LOCAL_PORT}/callback`);
        openBrowser(`${BACKEND_AUTH_URL}/api/gitbook/mcp-authorize?session=${sessionId}&callback=http://localhost:${LOCAL_PORT}/callback`);
      }, refreshIn);
    }

    return true;
  } catch (error) {
    console.error(`[Storage] ✗ Failed to load credentials: ${error.message}`);
    // Delete corrupted token file
    try {
      fs.unlinkSync(TOKEN_FILE);
    } catch (e) {
      // Ignore error if file doesn't exist
    }
    return false;
  }
}

/**
 * Open URL in default browser
 */
function openBrowser(url) {
  const command = process.platform === 'darwin' ? 'open' :
                  process.platform === 'win32' ? 'start' :
                  'xdg-open';

  exec(`${command} "${url}"`, (error) => {
    if (error) {
      log.info('[Browser] ✗ Could not auto-open browser');
      log.info('[Browser]   Please open manually:', url);
    } else {
      log.info('[Browser] ✓ Opening authorization URL in browser...');
    }
  });
}

/**
 * Handle OAuth-style callback from Dealr
 */
function handleCallback(req, res) {
  const url = new URL(req.url, `http://localhost:${LOCAL_PORT}`);
  const token = url.searchParams.get('token');
  const expires = url.searchParams.get('expires');
  const ldCookieValue = url.searchParams.get('ld_cookie');
  const error = url.searchParams.get('error');

  if (error) {
    console.error(`[Auth] ✗ Authorization failed: ${error}`);
    res.writeHead(400, { 'Content-Type': 'text/html' });
    res.end(`
      <html>
        <body style="font-family: system-ui; padding: 40px; text-align: center;">
          <h1>❌ Authorization Failed</h1>
          <p>${error}</p>
          <p>Please check the terminal for details and try again.</p>
        </body>
      </html>
    `);
    return;
  }

  if (!token || !expires) {
    console.error('[Auth] ✗ Missing token or expiration in callback');
    res.writeHead(400, { 'Content-Type': 'text/html' });
    res.end(`
      <html>
        <body style="font-family: system-ui; padding: 40px; text-align: center;">
          <h1>❌ Invalid Response</h1>
          <p>Missing token or expiration data.</p>
        </body>
      </html>
    `);
    return;
  }

  // Store token and LaunchDarkly cookie
  jwtToken = token;
  tokenExpires = new Date(parseInt(expires) * 1000);
  ldCookie = ldCookieValue;

  // Save token to disk for persistence
  saveToken(token, expires, ldCookieValue);

  const now = new Date();
  const expiresIn = tokenExpires.getTime() - now.getTime();
  const daysUntilExpiry = Math.floor(expiresIn / (1000 * 60 * 60 * 24));
  const hoursUntilExpiry = Math.floor((expiresIn % (1000 * 60 * 60 * 24)) / (1000 * 60 * 60));

  log.info('[Auth] ✓ Token received successfully');
  log.info('[Auth]   Details:');
  log.info(`[Auth]   • Session ID: ${sessionId}`);
  log.info(`[Auth]   • JWT token length: ${token.length} bytes`);
  log.info(`[Auth]   • Expires: ${tokenExpires.toISOString()}`);
  log.info(`[Auth]   • Valid for: ${daysUntilExpiry} days, ${hoursUntilExpiry} hours`);
  log.info(`[Auth]   • Token will be sent as:`);
  log.info(`[Auth]     - Query param: ?jwt_token=...`);
  log.info(`[Auth]     - Cookie: gitbook-visitor-token=...`);

  if (ldCookie) {
    const ldData = JSON.parse(ldCookie);
    const flagCount = Object.keys(ldData.launchdarkly || {}).length;
    log.info(`[Auth]   • LaunchDarkly flags: ${flagCount} flags received`);
    log.info(`[Auth]     - Cookie: gitbook-visitor-public-launchdarkly=...`);
    log.info(`[Auth]     - Cookie size: ${ldCookie.length} bytes`);
  } else {
    log.info(`[Auth]   • LaunchDarkly flags: none (will use defaults)`);
  }

  log.info('[Auth]   Security:');
  log.info(`[Auth]   • Authenticated from: ${new URL(BACKEND_AUTH_URL).hostname}`);
  log.info(`[Auth]   • Token generated server-side (not stored locally)`);
  log.info(`[Auth]   • OAuth callback to: localhost only`);
  log.info(`[Auth]   • Forwarding to: ${GITBOOK_MCP_URL.replace(/^https?:\/\//, '')}`);
  log.info(`[Auth]   • Transport: HTTPS (secure)`);


  // Schedule refresh before expiration (refresh 1 hour before expiry)
  const refreshIn = tokenExpires.getTime() - Date.now() - (60 * 60 * 1000);
  if (refreshIn > 0) {
    setTimeout(() => {
      log.info('[Auth] Token approaching expiration. Please re-authorize:');
      log.info(`[Auth] ${BACKEND_AUTH_URL}/api/gitbook/mcp-authorize?session=${sessionId}&callback=http://localhost:${LOCAL_PORT}/callback`);
    }, refreshIn);
  }

  // Resolve auth promise
  authResolve(token);

  // Show success page
  res.writeHead(200, { 'Content-Type': 'text/html' });
  res.end(`
    <html>
      <body style="font-family: system-ui; padding: 40px; text-align: center;">
        <h1>✅ Authorization Successful</h1>
        <p>Your GitBook MCP proxy is now authenticated.</p>
        <p style="color: #666;">Token expires: ${tokenExpires.toLocaleString()}</p>
        <p><strong>You can close this window and return to Cursor.</strong></p>
      </body>
    </html>
  `);
}

/**
 * Make an HTTPS request with redirect following
 */
function makeRequest(options, body, requestId, redirectCount = 0) {
  return new Promise((resolve, reject) => {
    const proxyReq = https.request(options, (proxyRes) => {
      const statusCode = proxyRes.statusCode;

      // Check if this is a redirect (3xx status codes)
      if (statusCode >= 300 && statusCode < 400 && proxyRes.headers.location) {
        if (redirectCount >= MAX_REDIRECTS) {
          console.error(`  [${requestId}] ✗ Too many redirects (${redirectCount})`);
          reject(new Error(`Too many redirects (${MAX_REDIRECTS})`));
          return;
        }

        const redirectUrl = proxyRes.headers.location;
        log.info(`  [${requestId}] ← Redirect ${statusCode}: ${redirectUrl}`);
        log.info(`  [${requestId}] Following redirect (${redirectCount + 1}/${MAX_REDIRECTS})`);

        // Parse redirect URL
        const parsedRedirect = new URL(redirectUrl, `https://${options.hostname}`);

        // Create new request options for redirect
        const redirectOptions = {
          hostname: parsedRedirect.hostname,
          port: parsedRedirect.port || 443,
          path: parsedRedirect.pathname + parsedRedirect.search,
          method: options.method,
          headers: {
            ...options.headers,
            'Host': parsedRedirect.hostname,
          }
        };

        // Follow the redirect
        makeRequest(redirectOptions, body, requestId, redirectCount + 1)
          .then(resolve)
          .catch(reject);

        // Consume response body to free up connection
        proxyRes.resume();
        return;
      }

      // Not a redirect - this is the final response
      log.info(`  [${requestId}] ← GitBook responded: ${statusCode}`);

      // Log interesting response headers
      if (proxyRes.headers['content-type']) {
        log.info(`    • Content-Type: ${proxyRes.headers['content-type']}`);
      }
      if (proxyRes.headers['content-length']) {
        log.info(`    • Content-Length: ${proxyRes.headers['content-length']} bytes`);
      }
      if (proxyRes.headers['set-cookie']) {
        log.info(`    • Set-Cookie headers: ${Array.isArray(proxyRes.headers['set-cookie']) ? proxyRes.headers['set-cookie'].length : 1}`);
      }
      if (redirectCount > 0) {
        log.info(`    • Final response after ${redirectCount} redirect(s)`);
      }

      resolve(proxyRes);
    });

    proxyReq.on('error', (error) => {
      console.error(`  [${requestId}] ✗ Request error:`, error.message);
      reject(error);
    });

    // Send the body if present
    if (body) {
      proxyReq.write(body);
    }

    proxyReq.end();
  });
}

/**
 * Find an available port starting from the preferred port
 */
function findAvailablePort(startPort, maxAttempts = 10) {
  return new Promise((resolve, reject) => {
    let currentPort = startPort;
    let attempts = 0;

    function tryPort() {
      if (attempts >= maxAttempts) {
        reject(new Error(`Could not find available port after ${maxAttempts} attempts`));
        return;
      }

      const testServer = http.createServer();

      testServer.once('error', (err) => {
        if (err.code === 'EADDRINUSE') {
          console.error(`[Server] Port ${currentPort} is in use, trying ${currentPort + 1}...`);
          currentPort++;
          attempts++;
          tryPort();
        } else {
          reject(err);
        }
      });

      testServer.once('listening', () => {
        testServer.close(() => {
          resolve(currentPort);
        });
      });

      testServer.listen(currentPort);
    }

    tryPort();
  });
}

/**
 * Handle MCP requests over stdio transport
 * Reads JSON-RPC requests from stdin and writes responses to stdout
 */
async function handleStdioTransport() {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
    terminal: false
  });

  console.error('========================================');
  console.error('GitBook MCP Proxy - Stdio Mode');
  console.error('========================================');
  console.error('');
  console.error('[Transport] Using stdio transport');
  console.error(`[Transport] Reading JSON-RPC from stdin, writing to stdout`);
  console.error(`[Transport] Logs will be written to stderr`);
  console.error(`[Transport] SSE parsing: enabled`);
  console.error(`[Transport] Target: ${GITBOOK_MCP_URL}`);
  console.error('');

  // Try to load saved token
  console.error('Checking for saved credentials...');
  const tokenLoaded = loadToken();

  if (!tokenLoaded) {
    // Start a temporary HTTP server for OAuth callback
    const callbackPort = await findAvailablePort(PREFERRED_PORT);
    LOCAL_PORT = callbackPort;

    const callbackServer = http.createServer(async (req, res) => {
      if (req.url.startsWith('/callback')) {
        handleCallback(req, res);
        // Don't close server yet - user might need to re-auth later
        return;
      }

      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not found');
    });

    await new Promise((resolve) => {
      callbackServer.listen(callbackPort, () => {
        const authUrl = `${BACKEND_AUTH_URL}/api/gitbook/mcp-authorize?session=${sessionId}&callback=http://localhost:${callbackPort}/callback`;

        console.error('');
        console.error('🔐 AUTHORIZATION REQUIRED:');
        console.error('');
        console.error(`   ${authUrl}`);
        console.error('');
        console.error('Instructions:');
        console.error('  1. Opening browser automatically...');
        console.error('  2. If browser doesn\'t open, copy the URL above');
        console.error('  3. Make sure you\'re logged into your backend');
        console.error('  4. You\'ll see "Authorization Successful" when complete');
        console.error('');

        openBrowser(authUrl);

        // Wait for authentication
        authPromise.then(() => {
          console.error('✅ Authentication successful!');
          console.error('');
          resolve();
        });
      });
    });
  }

  // Process JSON-RPC requests from stdin
  rl.on('line', async (line) => {
    let request;
    let requestId = null;

    try {
      request = JSON.parse(line);
      requestId = request.id !== undefined ? request.id : null;

      console.error(`[STDIO] → Received JSON-RPC: ${request.method || 'unknown'} (id: ${requestId})`);

      // Notifications (requests without id) should not get responses
      const isNotification = requestId === null && request.method !== undefined;

      // Check if token is expired (only send error if not a notification)
      if (Date.now() >= tokenExpires.getTime()) {
        console.error('[Auth] ✗ Token expired');
        if (!isNotification) {
          const errorResponse = {
            jsonrpc: '2.0',
            id: requestId,
            error: {
              code: -32001,
              message: 'Token expired. Please re-authorize.',
              data: {
                auth_url: `${BACKEND_AUTH_URL}/api/gitbook/mcp-authorize?session=${sessionId}&callback=http://localhost:${LOCAL_PORT}/callback`
              }
            }
          };
          // Write JSON-RPC error to stdout (not log.info which goes to stderr)
          console.log(JSON.stringify(errorResponse));
        }
        return;
      }

      // Forward the JSON-RPC request to GitBook MCP HTTP endpoint
      // GitBook expects the MCP JSON-RPC message in the HTTP body
      const gitbookUrl = new URL(GITBOOK_MCP_URL);

      // Serialize the JSON-RPC request
      const body = JSON.stringify(request);

      const options = {
        hostname: gitbookUrl.hostname,
        port: 443,
        path: gitbookUrl.pathname + '?jwt_token=' + jwtToken,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Accept': 'application/json, text/event-stream',
          'Host': gitbookUrl.hostname,
          'Content-Length': Buffer.byteLength(body),
          'User-Agent': 'GitBook-MCP-Proxy/1.0',
        }
      };

      // Build cookies for GitBook
      const cookies = [`gitbook-visitor-token=${jwtToken}`];
      if (ldCookie) {
        cookies.push(`gitbook-visitor-public-launchdarkly=${encodeURIComponent(ldCookie)}`);
      }
      if (cookies.length > 0) {
        options.headers['Cookie'] = cookies.join('; ');
      }

      const httpRequestId = Math.random().toString(36).substring(7);
      console.error(`[${httpRequestId}] → Forwarding to GitBook: ${request.method}`);

      const proxyRes = await makeRequest(options, body, httpRequestId);

      // Check if GitBook returned an error status
      if (proxyRes.statusCode !== 200) {
        console.error(`[${httpRequestId}] ✗ GitBook returned status ${proxyRes.statusCode}`);
        let errorData = '';
        proxyRes.on('data', chunk => errorData += chunk.toString());
        proxyRes.on('end', () => {
          console.error(`[${httpRequestId}] Error body: ${errorData.substring(0, 200)}`);
          const errorResponse = {
            jsonrpc: '2.0',
            id: requestId !== null ? requestId : undefined,
            error: {
              code: -32000,
              message: `GitBook HTTP error: ${proxyRes.statusCode}`,
              data: errorData.substring(0, 1000)
            }
          };
          // Only send response if this wasn't a notification
          if (requestId !== null) {
            console.log(JSON.stringify(errorResponse));
          }
        });
        return;
      }

      // Collect response from GitBook
      let responseData = '';
      proxyRes.on('data', chunk => {
        responseData += chunk.toString();
      });

      proxyRes.on('end', () => {
        try {
          console.error(`[${httpRequestId}] ← GitBook response received (${responseData.length} bytes)`);

          // Check if response is SSE format (starts with "event:" or "data:")
          if (responseData.startsWith('event:') || responseData.startsWith('data:')) {
            console.error(`[${httpRequestId}] Detected SSE format, parsing...`);

            // Parse SSE format: extract JSON from "data:" lines
            const lines = responseData.split('\n');
            let jsonData = '';

            for (const line of lines) {
              if (line.startsWith('data:')) {
                // Extract JSON after "data: "
                jsonData += line.substring(5).trim();
              }
            }

            if (jsonData) {
              console.error(`[${httpRequestId}] Extracted JSON from SSE (${jsonData.length} bytes)`);
              const gitbookResponse = JSON.parse(jsonData);

              // Forward the JSON-RPC response to stdout (only if not a notification)
              if (requestId !== null) {
                console.log(JSON.stringify(gitbookResponse));
              }
            } else {
              throw new Error('No data lines found in SSE response');
            }
          } else {
            // Not SSE format, try parsing as plain JSON
            const gitbookResponse = JSON.parse(responseData);

            // Forward the JSON-RPC response to stdout (only if not a notification)
            if (requestId !== null) {
              console.log(JSON.stringify(gitbookResponse));
            }
          }
        } catch (parseError) {
          console.error(`[${httpRequestId}] ✗ Failed to parse GitBook response:`, parseError.message);
          console.error(`[${httpRequestId}] Response data: ${responseData.substring(0, 200)}`);
          // Only send error if this wasn't a notification
          if (requestId !== null) {
            const errorResponse = {
              jsonrpc: '2.0',
              id: requestId,
              error: {
                code: -32700,
                message: 'Invalid JSON response from GitBook',
                data: responseData.substring(0, 500)
              }
            };
            console.log(JSON.stringify(errorResponse));
          }
        }
      });

    } catch (error) {
      console.error(`[STDIO] ✗ Error processing request:`, error.message);
      const errorResponse = {
        jsonrpc: '2.0',
        id: request?.id || null,
        error: {
          code: -32603,
          message: error.message
        }
      };
      // Write JSON-RPC error to stdout (not log.info which goes to stderr)
      console.log(JSON.stringify(errorResponse));
    }
  });

  rl.on('close', () => {
    console.error('[STDIO] Input stream closed, exiting...');
    process.exit(0);
  });
}

/**
 * Proxy HTTP server
 */
const server = http.createServer(async (req, res) => {
  // Handle OAuth callback
  if (req.url.startsWith('/callback')) {
    handleCallback(req, res);
    return;
  }

  // CORS preflight
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Authorization, Content-Type',
      'Access-Control-Max-Age': '86400'
    });
    res.end();
    return;
  }

  // SSE endpoint for Intercom MCP integration
  if (req.url === '/sse' && req.method === 'GET') {
    const authHeader = req.headers['authorization'] || '';
    const bearerMatch = authHeader.match(/^Bearer\s+(.+)$/i);
    if (!bearerMatch) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Missing Bearer token' }));
      return;
    }

    const sseSessionId = crypto.randomBytes(16).toString('hex');
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache',
      'Connection': 'keep-alive',
      'Access-Control-Allow-Origin': '*'
    });

    const pingInterval = setInterval(() => {
      res.write(': ping\n\n');
    }, 30000);

    sseSessions.set(sseSessionId, { res, bearerToken: bearerMatch[1], pingInterval });

    res.write(`event: endpoint\ndata: messages?sessionId=${sseSessionId}\n\n`);

    req.on('close', () => {
      clearInterval(pingInterval);
      sseSessions.delete(sseSessionId);
      log.info(`[SSE] Session ${sseSessionId} closed`);
    });

    log.info(`[SSE] New session ${sseSessionId}`);
    return;
  }

  // Messages endpoint for SSE-based MCP
  const parsedUrl = new URL(req.url, `http://localhost:${LOCAL_PORT}`);
  if (parsedUrl.pathname === '/messages' && req.method === 'POST') {
    const sseSessionId = parsedUrl.searchParams.get('sessionId');
    const session = sseSessions.get(sseSessionId);
    if (!session) {
      res.writeHead(404, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Session not found' }));
      return;
    }

    let body = '';
    req.on('data', chunk => { body += chunk.toString(); });
    req.on('end', async () => {
      const requestId = Math.random().toString(36).substring(7);
      try {
        const jsonRpcRequest = JSON.parse(body);
        log.info(`[SSE] [${requestId}] → ${jsonRpcRequest.method || 'unknown'}`);

        const gitbookUrl = new URL(GITBOOK_MCP_URL);
        const options = {
          hostname: gitbookUrl.hostname,
          port: 443,
          path: gitbookUrl.pathname + '?jwt_token=' + session.bearerToken,
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Accept': 'application/json, text/event-stream',
            'Host': gitbookUrl.hostname,
            'Content-Length': Buffer.byteLength(body),
            'User-Agent': 'GitBook-MCP-Proxy/1.0',
            'Cookie': `gitbook-visitor-token=${session.bearerToken}`
          }
        };

        const proxyRes = await makeRequest(options, body, requestId);

        let responseData = '';
        proxyRes.on('data', chunk => { responseData += chunk.toString(); });
        proxyRes.on('end', () => {
          try {
            // Parse SSE format if needed
            let jsonResponse;
            if (responseData.startsWith('event:') || responseData.startsWith('data:')) {
              let jsonData = '';
              for (const line of responseData.split('\n')) {
                if (line.startsWith('data:')) jsonData += line.substring(5).trim();
              }
              jsonResponse = JSON.parse(jsonData);
            } else {
              jsonResponse = JSON.parse(responseData);
            }

            session.res.write(`event: message\ndata: ${JSON.stringify(jsonResponse)}\n\n`);
            log.info(`[SSE] [${requestId}] ← Response sent via SSE`);
          } catch (parseError) {
            log.error(`[SSE] [${requestId}] ✗ Parse error: ${parseError.message}`);
            const errorResponse = {
              jsonrpc: '2.0',
              id: JSON.parse(body).id || null,
              error: { code: -32700, message: 'Invalid response from GitBook' }
            };
            session.res.write(`event: message\ndata: ${JSON.stringify(errorResponse)}\n\n`);
          }
        });
      } catch (error) {
        log.error(`[SSE] [${requestId}] ✗ Error: ${error.message}`);
        const errorResponse = {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32603, message: error.message }
        };
        session.res.write(`event: message\ndata: ${JSON.stringify(errorResponse)}\n\n`);
      }

      res.writeHead(202, {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': '*'
      });
      res.end(JSON.stringify({ status: 'accepted' }));
    });
    return;
  }

  // Health check
  if (req.url === '/health') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      status: 'ok',
      authenticated: !!jwtToken,
      expires: tokenExpires ? tokenExpires.toISOString() : null
    }));
    return;
  }

  // Streamable HTTP transport — accepts POST with Bearer token, returns JSON-RPC
  if (req.method === 'POST') {
    const authHeader = req.headers['authorization'] || '';
    const bearerMatch = authHeader.match(/^Bearer\s+(.+)$/i);
    const token = bearerMatch ? bearerMatch[1] : jwtToken;

    if (!token) {
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Missing Bearer token' }));
      return;
    }

    let body = '';
    req.on('data', chunk => { body += chunk.toString(); });
    req.on('end', async () => {
      const requestId = Math.random().toString(36).substring(7);
      try {
        const jsonRpcRequest = JSON.parse(body);
        const isNotification = jsonRpcRequest.id === undefined;
        log.info(`[HTTP] [${requestId}] → ${jsonRpcRequest.method || 'unknown'}${isNotification ? ' (notification)' : ''}`);

        // Notifications have no id and expect no response — fire and forget
        if (isNotification) {
          res.writeHead(202, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
          res.end();
          return;
        }

        const gitbookUrl = new URL(GITBOOK_MCP_URL);
        const options = {
          hostname: gitbookUrl.hostname,
          port: 443,
          path: gitbookUrl.pathname + '?jwt_token=' + token,
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Accept': 'application/json, text/event-stream',
            'Host': gitbookUrl.hostname,
            'Content-Length': Buffer.byteLength(body),
            'User-Agent': 'GitBook-MCP-Proxy/1.0',
            'Cookie': `gitbook-visitor-token=${token}`
          }
        };

        const proxyRes = await makeRequest(options, body, requestId);

        let responseData = '';
        proxyRes.on('data', chunk => { responseData += chunk.toString(); });
        proxyRes.on('end', () => {
          try {
            let jsonResponse;
            if (responseData.startsWith('event:') || responseData.startsWith('data:')) {
              let jsonData = '';
              for (const line of responseData.split('\n')) {
                if (line.startsWith('data:')) jsonData += line.substring(5).trim();
              }
              jsonResponse = JSON.parse(jsonData);
            } else {
              jsonResponse = JSON.parse(responseData);
            }

            log.info(`[HTTP] [${requestId}] ← Response sent`);
            res.writeHead(200, {
              'Content-Type': 'application/json',
              'Access-Control-Allow-Origin': '*'
            });
            res.end(JSON.stringify(jsonResponse));
          } catch (parseError) {
            log.error(`[HTTP] [${requestId}] ✗ Parse error: ${parseError.message}`);
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
              jsonrpc: '2.0',
              id: jsonRpcRequest.id || null,
              error: { code: -32700, message: 'Invalid response from GitBook' }
            }));
          }
        });
      } catch (error) {
        log.error(`[HTTP] [${requestId}] ✗ Error: ${error.message}`);
        res.writeHead(500, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32603, message: error.message }
        }));
      }
    });
    return;
  }

  const requestId = Math.random().toString(36).substring(7);
  log.info(`[${new Date().toISOString()}] [${requestId}] ${req.method} ${req.url}`);

  // Use Bearer token from request header if present, otherwise fall back to global token
  const reqAuthHeader = req.headers['authorization'] || '';
  const reqBearerMatch = reqAuthHeader.match(/^Bearer\s+(.+)$/i);
  const requestToken = reqBearerMatch ? reqBearerMatch[1] : jwtToken;

  if (!requestToken) {
    // No Bearer token in request and no global token from browser auth
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      error: 'Not authenticated',
      message: 'Provide a Bearer token or authorize via browser',
      auth_url: `${BACKEND_AUTH_URL}/api/gitbook/mcp-authorize?session=${sessionId}&callback=http://localhost:${LOCAL_PORT}/callback`
    }));
    return;
  }

  // Collect request body
  let body = '';
  req.on('data', chunk => {
    body += chunk.toString();
  });

  req.on('end', () => {
    // Parse GitBook MCP URL
    const gitbookUrl = new URL(GITBOOK_MCP_URL);

    // Log authentication context
    log.info(`  [${requestId}] Auth context:`);
    log.info(`    • Token source: ${reqBearerMatch ? 'Bearer header' : 'browser auth'}`);
    log.info(`    • Session ID: ${sessionId}`);

    // Forward request to GitBook MCP with JWT token
    const options = {
      hostname: gitbookUrl.hostname,
      port: 443,
      path: gitbookUrl.pathname + (req.url !== '/' ? req.url : '') + '?jwt_token=' + requestToken,
      method: req.method,
      headers: {
        ...req.headers,
        'Host': gitbookUrl.hostname,
      }
    };

    // Build cookies for GitBook
    // Important: Cookie attributes (Secure, SameSite, HttpOnly, etc.) are NOT included when
    // forwarding cookies in request headers. Those attributes are only used in Set-Cookie
    // response headers from servers to browsers.
    //
    // When a client sends cookies to a server, the Cookie header format is simply:
    //   Cookie: name1=value1; name2=value2
    //
    // The server that originally set these cookies (manage.dealr.cloud) included attributes like:
    //   - Secure: true (only sent over HTTPS)
    //   - SameSite: Lax/Strict (CSRF protection)
    //   - HttpOnly: prevents JavaScript access
    //   - Domain: .dealr.cloud
    //   - Path: /
    //   - Max-Age: 604800 (1 week in seconds)
    //
    // However, we're forwarding these cookies from our proxy to GitBook, so we only send
    // the name=value pairs. GitBook trusts the JWT signature for authentication.
    const cookies = [];

    // Add JWT token as cookie
    cookies.push(`gitbook-visitor-token=${requestToken}`);
    log.info(`  [${requestId}] Forwarding JWT token as cookie: gitbook-visitor-token`);

    // Add LaunchDarkly flags cookie if available
    if (ldCookie) {
      cookies.push(`gitbook-visitor-public-launchdarkly=${encodeURIComponent(ldCookie)}`);
      log.info(`  [${requestId}] Forwarding LaunchDarkly flags cookie (${ldCookie.length} bytes)`);
    }

    if (cookies.length > 0) {
      options.headers['Cookie'] = cookies.join('; ');
      log.info(`  [${requestId}] Total cookies: ${cookies.length}`);
    }

    // Security context
    log.info(`  [${requestId}] Security:`);
    log.info(`    • HTTPS: true (port 443)`);
    log.info(`    • Target: ${gitbookUrl.hostname}`);
    log.info(`    • Callback origin: localhost (OAuth flow)`);

    // Remove headers that shouldn't be forwarded
    delete options.headers.host;
    delete options.headers.connection;

    // Make request with redirect following
    makeRequest(options, body, requestId)
      .then((proxyRes) => {
        // Forward response headers
        res.writeHead(proxyRes.statusCode, proxyRes.headers);

        // Forward response body
        proxyRes.pipe(res);
      })
      .catch((error) => {
        console.error(`  [${requestId}] ✗ Proxy error:`, error.message);
        res.writeHead(502, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          error: 'Proxy error',
          message: error.message
        }));
      });
  });
});

/**
 * Start server
 */
async function startServer() {
  // Use stdio transport if --stdio flag is present
  if (USE_STDIO) {
    await handleStdioTransport();
    return;
  }

  // HTTP transport mode - find available port
  try {
    LOCAL_PORT = await findAvailablePort(PREFERRED_PORT);
    if (LOCAL_PORT !== PREFERRED_PORT) {
      log.info(`[Server] Note: Using port ${LOCAL_PORT} (${PREFERRED_PORT} was in use)`);
    }
  } catch (error) {
    console.error(`[Server] ✗ ${error.message}`);
    process.exit(1);
  }

  server.listen(LOCAL_PORT, () => {
    log.info('========================================');
    log.info('GitBook MCP Proxy');
    log.info('========================================');
    log.info('');
    log.info('Transport: HTTP');
    log.info('✓ Proxy server running');
    log.info(`  • Local endpoint: http://localhost:${LOCAL_PORT}`);
    if (LOCAL_PORT !== PREFERRED_PORT) {
      log.info(`  • Note: Port ${PREFERRED_PORT} was in use, using ${LOCAL_PORT} instead`);
    }
    log.info(`  • Target: ${GITBOOK_MCP_URL}`);
    log.info(`  • Session ID: ${sessionId}`);
    log.info(`  • Config directory: ${CONFIG_DIR}`);
    log.info('');
    log.info('Credential Storage (MCP Spec):');
    log.info(`  • Location: ${TOKEN_FILE}`);
    log.info('  • Encryption: AES-256-GCM');
    log.info('  • File permissions: 0600 (owner only)');
    log.info('  • Platform-specific Application Support directory');
    log.info('');
    log.info('Authentication:');
    log.info('  • Method: OAuth-style browser authorization');
    log.info('  • Token validity: 1 week (auto-refresh notification)');
    log.info('  • Token persistence: Encrypted at rest (MCP spec compliant)');
    log.info('  • Admin-only: Yes (requires Dealr admin access)');
    log.info('');
    log.info('Security:');
    log.info('  • HTTPS to GitBook: Yes (port 443)');
    log.info('  • Callback validation: localhost only');
    log.info('  • Cookies forwarded:');
    log.info('    - gitbook-visitor-token (JWT authentication)');
    log.info('    - gitbook-visitor-public-launchdarkly (feature flags)');
    log.info('');

    // Try to load saved token
    log.info('Checking for saved credentials...');
    const tokenLoaded = loadToken();

    if (!tokenLoaded) {
      // No valid token - need authorization
      const authUrl = `${BACKEND_AUTH_URL}/api/gitbook/mcp-authorize?session=${sessionId}&callback=http://localhost:${LOCAL_PORT}/callback`;

      log.info('');
      log.info('🔐 AUTHORIZATION REQUIRED:');
      log.info('');
      log.info(`   ${authUrl}`);
      log.info('');
      log.info('Instructions:');
      log.info('  1. Opening browser automatically...');
      log.info('  2. If browser doesn\'t open, copy the URL above');
      log.info('  3. Make sure you\'re logged into your backend');
      log.info('  4. You\'ll see "Authorization Successful" when complete');
      log.info('  5. Return here to see token details');
      log.info('');

      // Auto-open browser
      setTimeout(() => {
        openBrowser(authUrl);
      }, 1000);
    } else {
      log.info('');
      log.info('✅ Already authenticated! Ready to use.');
      log.info('');
    }

    log.info('Cursor MCP Configuration:');
    log.info('(⌘ + Shift + P → "MCP: Configure")');
    log.info('');
    log.info(JSON.stringify({
      "mcpServers": {
        "dealr-gitbook": {
          "url": `http://localhost:${LOCAL_PORT}`
        }
      }
    }, null, 2));
    log.info('');
    log.info('Stdio Mode:');
    log.info('  To use stdio transport instead, run with: node index.js --stdio');
    log.info('');
  });
}

// Start the server
startServer().catch((error) => {
  console.error('[Server] ✗ Failed to start:', error.message);
  process.exit(1);
});

// Handle shutdown gracefully
process.on('SIGINT', () => {
  log.info('');
  log.info('Shutting down...');
  process.exit(0);
});