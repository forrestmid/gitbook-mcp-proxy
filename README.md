# GitBook MCP Proxy

> OAuth-style authentication proxy for GitBook MCP with custom JWT authentication and secure credential storage.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Node.js Version](https://img.shields.io/badge/node-%3E%3D16-brightgreen)](https://nodejs.org)

A local proxy server that enables AI assistants (Cursor, Claude Desktop, etc.) to access your GitBook documentation via MCP (Model Context Protocol) with custom JWT authentication from your backend.

## Features

✨ **MCP-Compliant Credential Storage** - Encrypted at rest using AES-256-GCM
✨ **Platform-Specific Application Support** - Follows MCP ecosystem standards
✨ **OAuth-Style Authentication** - Secure browser-based authorization flow
✨ **Token Persistence** - Survives restarts with encrypted storage
✨ **Auto-Open Browser** - Automatically opens authorization URL
✨ **Automatic Redirect Following** - Handles HTTP 3xx redirects
✨ **Multi-Method Authentication** - Sends JWT as query param and cookie
✨ **LaunchDarkly Integration** - Forwards feature flags for adaptive content
✨ **Detailed Logging** - Request tracing, auth context, security info

## How It Works

```
┌─────────────────────────────────────────────────────────┐
│  1. Start proxy → generates session ID                  │
│  2. Browser opens → authenticate with your backend      │
│  3. Backend generates JWT → redirects to localhost      │
│  4. Proxy encrypts & stores credentials (MCP compliant) │
│  5. AI makes MCP request → proxy adds JWT + forwards    │
│  6. GitBook validates JWT → returns documentation       │
└─────────────────────────────────────────────────────────┘
```

## Prerequisites

- Node.js 16+
- A backend that can generate GitBook JWT tokens
- GitBook space with custom authentication enabled

## Installation

```bash
npm install
```

## Configuration

Create a `.env` file (or set environment variables):

```bash
# Required: Your authentication backend URL
BACKEND_AUTH_URL=https://your-backend.com

# Required: Your GitBook MCP endpoint
GITBOOK_MCP_URL=https://your-docs.gitbook.io/~gitbook/mcp

# Optional: Proxy port (default: 3333)
MCP_PROXY_PORT=3333
```

See `.env.example` for a template.

## Backend Requirements

Your backend must implement an authorization endpoint that:

1. **Authenticates the user** (via session cookie or other method)
2. **Generates a GitBook JWT token** with claims like:
   ```json
   {
     "iat": 1738478400,
     "exp": 1739083200,
     "user_context_id": "user-123",
     "organization_context_id": "org-456"
   }
   ```
3. **Redirects to callback** with token and optional LaunchDarkly cookie:
   ```
   http://localhost:3333/callback?token=JWT&expires=UNIX_TIMESTAMP&ld_cookie={...}
   ```

Query parameters received from proxy:
- `session` - Unique session ID for logging
- `callback` - Localhost callback URL (must validate this is localhost!)

Example authorization endpoint:
```php
public function gitbookMcpAuthorize() {
    // 1. Check authentication
    if (!authenticated()) {
        redirectToLogin();
    }

    // 2. Validate callback is localhost
    $callback = $_GET['callback'];
    if (!isLocalhost($callback)) {
        halt(400, "Callback must be localhost");
    }

    // 3. Generate JWT
    $jwt = generateGitbookJWT($user, $org);
    $expires = time() + 604800; // 1 week

    // 4. Get LaunchDarkly flags (optional)
    $ldFlags = getLaunchDarklyFlags($user);

    // 5. Redirect to callback
    redirect($callback . "?token=$jwt&expires=$expires&ld_cookie=" . urlencode($ldFlags));
}
```

## Usage

### 1. Start the Proxy

```bash
npm start
```

You'll see output with an authorization URL:

```
========================================
GitBook MCP Proxy
========================================

✓ Proxy server running
  • Local endpoint: http://localhost:3333
  • Target: https://your-docs.gitbook.io/~gitbook/mcp

🔐 AUTHORIZATION REQUIRED:
   https://your-backend.com/api/gitbook/mcp-authorize?session=abc123...

Opening browser automatically...
```

### 2. Authorize in Browser

- Browser opens automatically (or copy the URL)
- Log into your backend if needed
- Backend generates JWT and redirects back
- Proxy encrypts and saves credentials
- You'll see "Authorization Successful"

### 3. Configure Your AI Assistant

#### Cursor

Open Cursor settings: `⌘ + Shift + P` → "MCP: Configure"

```json
{
  "mcpServers": {
    "your-gitbook": {
      "url": "http://localhost:3333"
    }
  }
}
```

#### Claude Desktop

Edit `~/Library/Application Support/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "your-gitbook": {
      "url": "http://localhost:3333"
    }
  }
}
```

### 4. Use It!

Ask your AI assistant questions like:
- "What does the documentation say about feature flags?"
- "Search the docs for authentication examples"
- "Show me the API reference"

## Credential Storage (MCP Spec)

Following the Model Context Protocol specification for secure credential storage:

### Storage Locations (Platform-Specific)
- **macOS**: `~/Library/Application Support/gitbook-mcp-proxy/credentials.json`
- **Linux**: `~/.config/gitbook-mcp-proxy/credentials.json`
- **Windows**: `%APPDATA%/gitbook-mcp-proxy/credentials.json`

### Encryption
- **Algorithm**: AES-256-GCM (authenticated encryption)
- **Key Storage**: Machine-specific key in `.key` file
- **Permissions**: 0600 (owner read/write only)
- **Tamper Detection**: GCM auth tag ensures integrity

### Security Properties
- ✅ Credentials encrypted at rest
- ✅ Machine-specific encryption key
- ✅ Automatic cleanup of expired tokens
- ✅ Platform-specific Application Support directories
- ✅ Restrictive file permissions

## Security

✅ **MCP-compliant credential storage** - Follows Model Context Protocol security spec
✅ **Encrypted at rest** - AES-256-GCM authenticated encryption
✅ **No credentials in env vars** - OAuth-style browser authorization
✅ **Localhost callbacks only** - Backend must validate callback URL
✅ **Token expiration** - Tokens expire automatically
✅ **HTTPS only** - All GitBook communication over HTTPS
✅ **JWT signature verification** - GitBook validates token cryptographically
✅ **Restrictive file permissions** - 0600 on all credential files

## API Endpoints

| Endpoint | Method | Purpose |
|----------|--------|---------|
| `/callback` | GET | OAuth callback (receives token from backend) |
| `/health` | GET | Health check and authentication status |
| `/*` | * | MCP proxy (forwards all other requests to GitBook) |

### Health Check

```bash
curl http://localhost:3333/health
```

Response:
```json
{
  "status": "ok",
  "authenticated": true,
  "expires": "2026-02-10T12:00:00.000Z"
}
```

## Troubleshooting

### "BACKEND_AUTH_URL not set"

Set the `BACKEND_AUTH_URL` environment variable to your authentication backend.

### Authorization Timeout

The proxy waits 30 seconds for authorization. Complete the browser flow within that time, or the MCP request will timeout.

### Token Expired

Tokens expire based on your backend's configuration (typically 1 week). When expired:
1. Browser will auto-open to re-authorize
2. Or manually open the authorization URL shown in console

### Port Already in Use

```bash
# Find process using port 3333
lsof -ti:3333 | xargs kill

# Or use a different port
export MCP_PROXY_PORT=3334
npm start
```

### Corrupted Credentials

If credentials become corrupted, the proxy will automatically delete them and prompt for re-authorization.

## Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `BACKEND_AUTH_URL` | Yes | `https://your-backend.com` | Your authentication backend URL |
| `GITBOOK_MCP_URL` | Yes | `https://your-docs.gitbook.io/~gitbook/mcp` | Your GitBook MCP endpoint |
| `MCP_PROXY_PORT` | No | `3333` | Local proxy port |

## Development

```bash
# Install dependencies
npm install

# Run in development
npm start

# Run health check
npm run health
```

## Architecture

The proxy acts as a bridge between AI assistants and GitBook:

1. **Authentication Layer**: OAuth-style browser flow with your backend
2. **Credential Storage**: MCP-compliant encrypted storage
3. **Request Forwarding**: Adds JWT authentication to GitBook requests
4. **Cookie Management**: Forwards JWT + LaunchDarkly feature flags
5. **Redirect Handling**: Automatically follows HTTP 3xx redirects

## Related Resources

- [Model Context Protocol Specification](https://modelcontextprotocol.io/specification)
- [GitBook MCP Documentation](https://gitbook.com/docs/publishing-documentation/mcp-servers-for-published-docs)
- [GitBook Custom Authentication](https://gitbook.com/docs/publishing-documentation/authenticated-access/setting-up-a-custom-backend)

## License

MIT License - see [LICENSE](LICENSE) file for details

## Contributing

Contributions welcome! Please open an issue or PR.

## Author

Created by Forrest Middleton

## Support

If you encounter issues:
1. Check the [Troubleshooting](#troubleshooting) section
2. Review logs in the console
3. Open an issue on GitHub