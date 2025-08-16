import { generatePKCE } from "@openauthjs/openauth/pkce";

// Mirrors codex CLIENT_ID and issuer
const CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann";
const ISSUER = "https://auth.openai.com";

// Local ephemeral login server
async function startLocalServer() {
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req) {
      const url = new URL(req.url);
      if (url.pathname === "/auth/callback") {
        // Hand back code & state to waiting promise then show success page
        server.state.code = url.searchParams.get("code") || "";
        server.state.state = url.searchParams.get("state") || "";
        server.state.done?.resolve();
        return new Response(
          "<html><body><h1>Login successful</h1><p>You can close this window.</p></body></html>",
          { headers: { "Content-Type": "text/html; charset=utf-8" } },
        );
      }
      return new Response("Not found", { status: 404 });
    },
  });
  server.state = {};
  server.state.done = {};
  server.state.done.promise = new Promise((res) => (server.state.done.resolve = res));
  return server;
}

function buildAuthorizeUrl({ redirectUri, codeChallenge, state }) {
  const url = new URL(`${ISSUER}/oauth/authorize`);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", CLIENT_ID);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("scope", "openid profile email offline_access");
  url.searchParams.set("code_challenge", codeChallenge);
  url.searchParams.set("code_challenge_method", "S256");
  url.searchParams.set("id_token_add_organizations", "true");
  url.searchParams.set("codex_cli_simplified_flow", "true");
  url.searchParams.set("state", state);
  return url.toString();
}

async function exchangeCode({ code, redirectUri, codeVerifier }) {
  const res = await fetch(`${ISSUER}/oauth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      client_id: CLIENT_ID,
      code_verifier: codeVerifier,
    }),
  });
  if (!res.ok) return { type: "failed" };
  const json = await res.json();
  return {
    type: "success",
    id_token: json.id_token,
    access: json.access_token,
    refresh: json.refresh_token,
    expires: Date.now() + (json.expires_in ?? 0) * 1000,
  };
}

// Optional: exchange id_token for an API-key-like access token
async function exchangeForApiKey(idToken) {
  const res = await fetch(`${ISSUER}/oauth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:token-exchange",
      client_id: CLIENT_ID,
      requested_token: "openai-api-key",
      subject_token: idToken,
      subject_token_type: "urn:ietf:params:oauth:token-type:id_token",
    }),
  });
  if (!res.ok) return undefined;
  const json = await res.json();
  return json.access_token;
}

async function refreshTokens(refresh) {
  const res = await fetch(`${ISSUER}/oauth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      client_id: CLIENT_ID,
      grant_type: "refresh_token",
      refresh_token: refresh,
      scope: "openid profile email",
    }),
  });
  if (!res.ok) return undefined;
  const json = await res.json();
  return {
    id_token: json.id_token,
    access: json.access_token,
    refresh: json.refresh_token ?? refresh,
    expires: Date.now() + (json.expires_in ?? 0) * 1000,
  };
}

/** @type {import('@opencode-ai/plugin').Plugin} */
export async function ChatGPTAuthPlugin({ client }) {
  return {
    auth: {
      provider: "openai-chatgpt",
      async loader(getAuth, provider) {
        const auth = await getAuth();
        if (auth?.type === "oauth") {
          return {
            apiKey: "",
            async fetch(input, init = {}) {
              const current = await getAuth();
              if (current?.type !== "oauth") return fetch(input, init);

              if (!current.access || current.expires < Date.now()) {
                const updated = await refreshTokens(current.refresh);
                if (updated?.access) {
                  await client.auth.set({
                    path: { id: "openai-chatgpt" },
                    body: {
                      type: "oauth",
                      refresh: updated.refresh,
                      access: updated.access,
                      expires: updated.expires,
                    },
                  });
                  current.access = updated.access;
                }
              }

              const headers = {
                ...(init.headers || {}),
                authorization: `Bearer ${current.access}`,
              };
              delete headers["x-api-key"];
              return fetch(input, { ...init, headers });
            },
          };
        }
        return {};
      },
      methods: [
        {
          label: "ChatGPT (subscription)",
          type: "oauth",
          authorize: async () => {
            const server = await startLocalServer();
            const port = server.port;
            const redirectUri = `http://localhost:${port}/auth/callback`;

            const pkce = await generatePKCE();
            const state = crypto.randomUUID();

            const url = buildAuthorizeUrl({
              redirectUri,
              codeChallenge: pkce.challenge,
              state,
            });

            return {
              url,
              method: "auto",
              instructions: "Complete the login in your browser.",
              callback: async () => {
                await server.state.done.promise;
                try {
                  server.stop?.();
                } catch {}
                const { code, state: returnedState } = server.state;
                if (!code || !returnedState || !state || returnedState !== state) {
                  return { type: "failed" };
                }

                const exchanged = await exchangeCode({
                  code,
                  redirectUri,
                  codeVerifier: pkce.verifier,
                });
                if (exchanged.type !== "success") return exchanged;

                // Optional: request an API-key-like token via token-exchange
                await exchangeForApiKey(exchanged.id_token).catch(() => undefined);

                return {
                  type: "success",
                  refresh: exchanged.refresh,
                  access: exchanged.access,
                  expires: exchanged.expires,
                };
              },
            };
          },
        },
        {
          label: "Manually enter API Key",
          type: "api",
        },
      ],
    },
  };
}
