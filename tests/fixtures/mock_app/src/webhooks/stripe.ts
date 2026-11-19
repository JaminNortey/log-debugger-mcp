// Mock fixture source file for verifying container-to-local path correlation.
export interface StripeConfig {
  signingSecret: string;
  endpointUrl: string;
}

export interface AppConfig {
  env: string;
  stripe?: StripeConfig;
}

export function loadDefaults(): AppConfig {
  return { env: process.env.NODE_ENV ?? "development" };
}

export function validateEndpoint(url: string): boolean {
  return url.startsWith("https://");
}

export function formatWebhookHeader(secret: string): string {
  return `whsec_${secret.slice(0, 4)}`;
}

// Padding lines so verifyWebhookConfig lands on line 31 to match sample_error.log
export function noop1(): void {}
export function noop2(): void {}
export function noop3(): void {}
export function noop4(): void {}

export function verifyWebhookConfig(config: AppConfig): string {
  const secret = config.stripe!.signingSecret;
  if (!secret) {
    throw new Error("Missing Stripe signing secret");
  }
  return secret;
}
