// Settings every Node server shares (Contract 06 section 2.1).
import { Keyring } from "xwing-hpke";

export const keyring = () => Keyring.fromEnv(); // XWING_HPKE_KEYS

export const options = () => ({
  keyring: keyring(),
  requireEncryption: true,
  exemptPaths: ["/healthz"],
  windowSeconds: 300,
  bindTarget: true,
  maxBodyBytes: 1024 * 1024,
  servePublicKeys: process.env.SERVE_PUBLIC_KEYS === "1",
});

export const port = () => Number(process.env.PORT);
