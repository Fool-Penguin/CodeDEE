// TypeScript example demonstrating VULN-AUTH-001 (CWE-798: Hard-coded Credentials).

// VULNERABLE: hard-coded JWT secret and client secret
const jwtSecret = "super-secret-jwt-signing-key-2026";

export const oauthConfig = {
  clientId: "codedee-web-app",
  clientSecret: "cs_live_a1b2c3d4e5f6g7h8",
};

// SAFE: loaded from process.env (not flagged)
export const safeConfig = {
  jwtSecret: process.env.JWT_SECRET ?? "",
  clientSecret: process.env.OAUTH_CLIENT_SECRET ?? "",
};
