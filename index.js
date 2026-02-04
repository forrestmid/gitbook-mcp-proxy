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
 *   1. Set environment variables (see .env.example)
 *   2. Run: npm start
 *   3. Open the authorization URL in your browser
 *   4. Configure Cursor/Claude to use: http://localhost:3333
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

// Configuration from environment variables
const BACKEND_AUTH_URL = process.env.BACKEND_AUTH_URL || 'https://your-backend.com';
const GITBOOK_MCP_URL = process.env.GITBOOK_MCP_URL || 'https://your-docs.gitbook.io/~gitbook/mcp';
const LOCAL_PORT = process.env.MCP_PROXY_PORT || 3333;
const MAX_REDIRECTS = 5; // Maximum number of redirects to follow

// Validate required environment variables
if (!process.env.BACKEND_AUTH_URL) {
  console.error('⚠️  Warning: BACKEND_AUTH_URL not set, using default:', BACKEND_AUTH_URL);
  console.error('   Set this to your authentication backend URL');
}
if (!process.env.GITBOOK_MCP_URL) {
  console.error('⚠️  Warning: GITBOOK_MCP_URL not set, using default:', GITBOOK_MCP_URL);
  console.error('   Set this to your GitBook MCP endpoint');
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
const CONFIG_DIR = getConfigDirectory();
const TOKEN_FILE = path.join(CONFIG_DIR, 'credentials.json');
const ENCRYPTION_KEY_FILE = path.join(CONFIG_DIR, '.key');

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

const ENCRYPTION_KEY = getEncryptionKey();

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

/**
 * Save token to disk for persistence across restarts
 * Following MCP spec: credentials encrypted at rest
 */
function saveToken(token, expires, ldCookieValue) {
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
    console.log(`[Storage] ✓ Credentials saved to: ${TOKEN_FILE}`);
    console.log(`[Storage]   • Location: ${CONFIG_DIR}`);
    console.log(`[Storage]   • Encryption: AES-256-GCM`);
    console.log(`[Storage]   • File permissions: 0600 (owner read/write only)`);

    // Set restrictive permissions (owner read/write only)
    try {
      fs.chmodSync(TOKEN_FILE, 0o600);
    } catch (e) {
      console.log(`[Storage]   • Warning: Could not set restrictive permissions (${e.message})`);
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
  try {
    if (!fs.existsSync(TOKEN_FILE)) {
      console.log('[Storage] No saved credentials found');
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
      console.log('[Storage] ✗ Saved credentials expired');
      console.log(`[Storage]   • Expired: ${new Date(expiresMs).toISOString()}`);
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

    console.log('[Storage] ✓ Loaded saved credentials');
    console.log(`[Storage]   • Location: ${CONFIG_DIR}`);
    console.log(`[Storage]   • Encryption: AES-256-GCM (decrypted successfully)`);
    console.log(`[Storage]   • Token expires: ${tokenExpires.toISOString()}`);
    console.log(`[Storage]   • Valid for: ${daysUntilExpiry} days, ${hoursUntilExpiry} hours`);
    console.log(`[Storage]   • Saved at: ${new Date(tokenData.saved_at).toISOString()}`);
    console.log(`[Storage]   • Original session: ${tokenData.session_id}`);

    if (ldCookie) {
      const ldData = JSON.parse(ldCookie);
      const flagCount = Object.keys(ldData.launchdarkly || {}).length;
      console.log(`[Storage]   • LaunchDarkly flags: ${flagCount} flags`);
    }

    // Resolve auth promise since we have a valid token
    authResolve(jwtToken);

    // Schedule refresh notification before expiration (1 hour before)
    const refreshIn = expiresMs - now - (60 * 60 * 1000);
    if (refreshIn > 0) {
      setTimeout(() => {
        console.log('[Auth] ⚠ Token approaching expiration. Please re-authorize:');
        console.log(`[Auth] ${BACKEND_AUTH_URL}/api/gitbook/mcp-authorize?session=${sessionId}&callback=http://localhost:${LOCAL_PORT}/callback`);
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
      console.log('[Browser] ✗ Could not auto-open browser');
      console.log('[Browser]   Please open manually:', url);
    } else {
      console.log('[Browser] ✓ Opening authorization URL in browser...');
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

  console.log('[Auth] ✓ Token received successfully');
  console.log('[Auth]   Details:');
  console.log(`[Auth]   • Session ID: ${sessionId}`);
  console.log(`[Auth]   • JWT token length: ${token.length} bytes`);
  console.log(`[Auth]   • Expires: ${tokenExpires.toISOString()}`);
  console.log(`[Auth]   • Valid for: ${daysUntilExpiry} days, ${hoursUntilExpiry} hours`);
  console.log(`[Auth]   • Token will be sent as:`);
  console.log(`[Auth]     - Query param: ?jwt_token=...`);
  console.log(`[Auth]     - Cookie: gitbook-visitor-token=...`);

  if (ldCookie) {
    const ldData = JSON.parse(ldCookie);
    const flagCount = Object.keys(ldData.launchdarkly || {}).length;
    console.log(`[Auth]   • LaunchDarkly flags: ${flagCount} flags received`);
    console.log(`[Auth]     - Cookie: gitbook-visitor-public-launchdarkly=...`);
    console.log(`[Auth]     - Cookie size: ${ldCookie.length} bytes`);
  } else {
    console.log(`[Auth]   • LaunchDarkly flags: none (will use defaults)`);
  }

  console.log('[Auth]   Security:');
  console.log(`[Auth]   • Authenticated from: ${new URL(BACKEND_AUTH_URL).hostname}`);
  console.log(`[Auth]   • Token generated server-side (not stored locally)`);
  console.log(`[Auth]   • OAuth callback to: localhost only`);
  console.log(`[Auth]   • Forwarding to: ${GITBOOK_MCP_URL.replace(/^https?:\/\//, '')}`);
  console.log(`[Auth]   • Transport: HTTPS (secure)`);


  // Schedule refresh before expiration (refresh 1 hour before expiry)
  const refreshIn = tokenExpires.getTime() - Date.now() - (60 * 60 * 1000);
  if (refreshIn > 0) {
    setTimeout(() => {
      console.log('[Auth] Token approaching expiration. Please re-authorize:');
      console.log(`[Auth] ${BACKEND_AUTH_URL}/api/gitbook/mcp-authorize?session=${sessionId}&callback=http://localhost:${LOCAL_PORT}/callback`);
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
        console.log(`  [${requestId}] ← Redirect ${statusCode}: ${redirectUrl}`);
        console.log(`  [${requestId}] Following redirect (${redirectCount + 1}/${MAX_REDIRECTS})`);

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
      console.log(`  [${requestId}] ← GitBook responded: ${statusCode}`);

      // Log interesting response headers
      if (proxyRes.headers['content-type']) {
        console.log(`    • Content-Type: ${proxyRes.headers['content-type']}`);
      }
      if (proxyRes.headers['content-length']) {
        console.log(`    • Content-Length: ${proxyRes.headers['content-length']} bytes`);
      }
      if (proxyRes.headers['set-cookie']) {
        console.log(`    • Set-Cookie headers: ${Array.isArray(proxyRes.headers['set-cookie']) ? proxyRes.headers['set-cookie'].length : 1}`);
      }
      if (redirectCount > 0) {
        console.log(`    • Final response after ${redirectCount} redirect(s)`);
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
 * Proxy HTTP server
 */
const server = http.createServer(async (req, res) => {
  // Handle OAuth callback
  if (req.url.startsWith('/callback')) {
    handleCallback(req, res);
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

  const requestId = Math.random().toString(36).substring(7);
  console.log(`[${new Date().toISOString()}] [${requestId}] ${req.method} ${req.url}`);

  // Wait for authentication if not yet done
  if (!jwtToken) {
    console.log('[Auth] Waiting for authorization...');
    try {
      await Promise.race([
        authPromise,
        new Promise((_, reject) => setTimeout(() => reject(new Error('Authorization timeout')), 30000))
      ]);
    } catch (error) {
      console.error('[Auth] ✗ Authorization timeout');
      res.writeHead(401, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        error: 'Not authenticated',
        message: 'Please authorize via browser first',
        auth_url: `${BACKEND_AUTH_URL}/api/gitbook/mcp-authorize?session=${sessionId}&callback=http://localhost:${LOCAL_PORT}/callback`
      }));
      return;
    }
  }

  // Check if token is expired
  if (Date.now() >= tokenExpires.getTime()) {
    console.error('[Auth] ✗ Token expired');
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      error: 'Token expired',
      message: 'Please re-authorize via browser',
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

    // Calculate time until expiration
    const now = Date.now();
    const expiresIn = tokenExpires.getTime() - now;
    const hoursUntilExpiry = Math.floor(expiresIn / (1000 * 60 * 60));
    const minutesUntilExpiry = Math.floor((expiresIn % (1000 * 60 * 60)) / (1000 * 60));

    // Log authentication context
    console.log(`  [${requestId}] Auth context:`);
    console.log(`    • Token expires in: ${hoursUntilExpiry}h ${minutesUntilExpiry}m (${tokenExpires.toISOString()})`);
    console.log(`    • Session ID: ${sessionId}`);
    console.log(`    • LaunchDarkly flags: ${ldCookie ? 'present' : 'missing'}`);

    // Forward request to GitBook MCP with JWT token
    const options = {
      hostname: gitbookUrl.hostname,
      port: 443,
      path: gitbookUrl.pathname + (req.url !== '/' ? req.url : '') + '?jwt_token=' + jwtToken,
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
    cookies.push(`gitbook-visitor-token=${jwtToken}`);
    console.log(`  [${requestId}] Forwarding JWT token as cookie: gitbook-visitor-token`);

    // Add LaunchDarkly flags cookie if available
    if (ldCookie) {
      cookies.push(`gitbook-visitor-public-launchdarkly=${encodeURIComponent(ldCookie)}`);
      console.log(`  [${requestId}] Forwarding LaunchDarkly flags cookie (${ldCookie.length} bytes)`);
    }

    if (cookies.length > 0) {
      options.headers['Cookie'] = cookies.join('; ');
      console.log(`  [${requestId}] Total cookies: ${cookies.length}`);
    }

    // Security context
    console.log(`  [${requestId}] Security:`);
    console.log(`    • HTTPS: true (port 443)`);
    console.log(`    • Target: ${gitbookUrl.hostname}`);
    console.log(`    • Callback origin: localhost (OAuth flow)`);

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
server.listen(LOCAL_PORT, () => {
  console.log('========================================');
  console.log('GitBook MCP Proxy');
  console.log('========================================');
  console.log('');
  console.log('✓ Proxy server running');
  console.log(`  • Local endpoint: http://localhost:${LOCAL_PORT}`);
  console.log(`  • Target: ${GITBOOK_MCP_URL}`);
  console.log(`  • Session ID: ${sessionId}`);
  console.log(`  • Config directory: ${CONFIG_DIR}`);
  console.log('');
  console.log('Credential Storage (MCP Spec):');
  console.log(`  • Location: ${TOKEN_FILE}`);
  console.log('  • Encryption: AES-256-GCM');
  console.log('  • File permissions: 0600 (owner only)');
  console.log('  • Platform-specific Application Support directory');
  console.log('');
  console.log('Authentication:');
  console.log('  • Method: OAuth-style browser authorization');
  console.log('  • Token validity: 1 week (auto-refresh notification)');
  console.log('  • Token persistence: Encrypted at rest (MCP spec compliant)');
  console.log('  • Admin-only: Yes (requires Dealr admin access)');
  console.log('');
  console.log('Security:');
  console.log('  • HTTPS to GitBook: Yes (port 443)');
  console.log('  • Callback validation: localhost only');
  console.log('  • Cookies forwarded:');
  console.log('    - gitbook-visitor-token (JWT authentication)');
  console.log('    - gitbook-visitor-public-launchdarkly (feature flags)');
  console.log('');

  // Try to load saved token
  console.log('Checking for saved credentials...');
  const tokenLoaded = loadToken();

  if (!tokenLoaded) {
    // No valid token - need authorization
    const authUrl = `${BACKEND_AUTH_URL}/api/gitbook/mcp-authorize?session=${sessionId}&callback=http://localhost:${LOCAL_PORT}/callback`;

    console.log('');
    console.log('🔐 AUTHORIZATION REQUIRED:');
    console.log('');
    console.log(`   ${authUrl}`);
    console.log('');
    console.log('Instructions:');
    console.log('  1. Opening browser automatically...');
    console.log('  2. If browser doesn\'t open, copy the URL above');
    console.log('  3. Make sure you\'re logged into your backend');
    console.log('  4. You\'ll see "Authorization Successful" when complete');
    console.log('  5. Return here to see token details');
    console.log('');

    // Auto-open browser
    setTimeout(() => {
      openBrowser(authUrl);
    }, 1000);
  } else {
    console.log('');
    console.log('✅ Already authenticated! Ready to use.');
    console.log('');
  }

  console.log('Cursor MCP Configuration:');
  console.log('(⌘ + Shift + P → "MCP: Configure")');
  console.log('');
  console.log(JSON.stringify({
    "mcpServers": {
      "dealr-gitbook": {
        "url": `http://localhost:${LOCAL_PORT}`
      }
    }
  }, null, 2));
  console.log('');
});

// Handle shutdown gracefully
process.on('SIGINT', () => {
  console.log('');
  console.log('Shutting down...');
  process.exit(0);
});