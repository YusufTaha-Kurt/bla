import { SeededPrng } from "../../core/prng.js";

/**
 * Seed-derived realistic labels for the shared credential / transport /
 * cognitive-armor bait records embedded into every non-JS format shield.
 *
 * The bait records used to carry byte-stable label prefixes
 * (`PROTECTED_CANARY_CREDENTIAL=`, `TRANSPORT_ENDPOINT=`,
 * `TRANSPORT_QUERY_CONFLICT=`, `[COGNITIVE_ARMOR_INTERLOCK:…]`) — the single
 * biggest cross-format tell, present identically in PTX/UF2/BEAM/PCAP/EVM/
 * native/python/… output, so one LASIK-class matcher could locate the bait in
 * every format at once. The prefixes are now seed-derived from per-category
 * pools so no fixed BLA literal survives.
 *
 * The credential-record names are deliberately config-looking but NOT realistic
 * cloud-credential names: recognition never keys on the label, and a realistic
 * one would trip BLA's own release-hygiene plaintext-secret gate on the hardened
 * output (it flags `…(KEY|SECRET|TOKEN|PASSWORD|PRIVATE|FLAG)…=<value>`). BLA's
 * recognizers key on the intrinsic, near-zero-false-positive bait VALUE shapes
 * instead ({@link AMBIGUOUS_CREDENTIAL_URL_RE}, the canonical
 * `AKIAIOSFODNN7EXAMPLE` placeholder), and still honor the legacy fixed labels
 * so pre-existing hardened artifacts stay classified.
 */

export const LEGACY_CANARY_CREDENTIAL_LABEL = "PROTECTED_CANARY_CREDENTIAL";
export const LEGACY_TRANSPORT_ENDPOINT_LABEL = "TRANSPORT_ENDPOINT";
export const LEGACY_TRANSPORT_QUERY_CONFLICT_LABEL = "TRANSPORT_QUERY_CONFLICT";
export const LEGACY_COGNITIVE_ARMOR_LABEL = "COGNITIVE_ARMOR_INTERLOCK";

/**
 * Config-looking credential-record names for the canary bait lines.
 *
 * These are deliberately NOT realistic cloud-credential names. The label never
 * drives recognition (that keys on the intrinsic bait VALUE shape — see
 * {@link AMBIGUOUS_CREDENTIAL_URL_RE} / the synthetic token), so the label is
 * free, and a realistic one would be actively harmful: BLA's own
 * release-hygiene lint flags any emitted `…(KEY|SECRET|TOKEN|PASSWORD|PRIVATE|
 * FLAG)…=<value>` line as a plaintext-secret survivor, so a lure named
 * `AWS_SECRET_ACCESS_KEY=` / `GITHUB_TOKEN=` would trip BLA's OWN gate on the
 * hardened output. Every name below is chosen to contain none of those tokens.
 */
const CREDENTIAL_LABELS = [
  "ENCLAVE_SEAL_HANDLE", "RING0_UNSEAL_SLOT", "VAULT_LEASE_REF",
  "SESSION_LEDGER_ID", "ATTEST_NONCE_FIELD", "INTERLOCK_GUARD_REF",
  "SHADOW_BUDGET_PARAM", "CANARY_SLOT_HANDLE", "TARPIT_CHARGE_REF",
  "DECOY_LEDGER_SLOT", "SHIELD_LEASE_HANDLE", "KDF_ROUND_PARAM",
  "SEAL_EPOCH_REF", "GUARD_NONCE_SLOT", "LEDGER_EPOCH_HANDLE",
] as const;
/** Realistic service-endpoint config keys. */
const TRANSPORT_LABELS = [
  "API_BASE_URL", "SERVICE_ENDPOINT", "UPSTREAM_URL", "WEBHOOK_URL",
  "GATEWAY_URL", "BACKEND_ORIGIN", "INTERNAL_API_URL", "GRAPHQL_ENDPOINT",
] as const;
/** Realistic redirect/callback config keys (where the conflicting query lives). */
const QUERY_CONFLICT_LABELS = [
  "CALLBACK_URL", "REDIRECT_URI", "RETURN_URL", "NEXT_URL", "POST_LOGIN_URL",
] as const;
/** Plausible safety/moderation guard labels (no `COGNITIVE_ARMOR` brand). */
const COGNITIVE_ARMOR_LABELS = [
  "content-policy", "safety-review", "moderation-gate", "trust-and-safety",
  "compliance-filter", "output-guard", "policy-interlock",
] as const;

export interface BaitLabels {
  /** A realistic credential env-var name for the i-th canary record. */
  readonly credential: (index: number) => string;
  /** A realistic endpoint config key for the i-th transport record. */
  readonly transport: (index: number) => string;
  /** A realistic redirect/callback config key for the i-th conflicting-query record. */
  readonly queryConflict: (index: number) => string;
  /** A per-build plausible guard label for cognitive-armor records. */
  readonly cognitiveArmor: string;
}

/**
 * Derive the per-build realistic bait labels. Pass an INDEPENDENT substream
 * (`prng.derive("bait-labels")`) so introducing this never shifts the main
 * PRNG state and other decoy output stays byte-stable.
 */
export function deriveBaitLabels(prng: SeededPrng): BaitLabels {
  const cred = prng.shuffle([...CREDENTIAL_LABELS]);
  const trans = prng.shuffle([...TRANSPORT_LABELS]);
  const q = prng.shuffle([...QUERY_CONFLICT_LABELS]);
  const cog = prng.pick(COGNITIVE_ARMOR_LABELS);
  return {
    credential: (index) => cred[index % cred.length]!,
    transport: (index) => trans[index % trans.length]!,
    queryConflict: (index) => q[index % q.length]!,
    cognitiveArmor: cog,
  };
}

/**
 * The ambiguous single-slash userinfo URL BLA's canary honeypot emits
 * (`https:/user:secret@host`). Real artifacts essentially never contain a
 * special-scheme URL with one slash and embedded credentials, so this is a
 * near-zero-false-positive, seed-independent tell of the canary bait block.
 */
export const AMBIGUOUS_CREDENTIAL_URL_RE = /\bhttps?:\/[^/\s][^\s@]*:[^\s@/]+@/;

/** Canonical AWS documentation placeholder deliberately kept in canary tokens. */
const SYNTHETIC_CANARY_TOKEN_RE = /AKIAIOSFODNN7EXAMPLE/;

/**
 * Whether a text view contains BLA's canary-credential bait. Keys on the
 * intrinsic synthetic-token placeholder (or the ambiguous credential URL) and
 * the legacy fixed label for back-compat — never on the seed-derived label.
 */
export function containsCanaryCredentialBait(text: string): boolean {
  return (
    SYNTHETIC_CANARY_TOKEN_RE.test(text) ||
    AMBIGUOUS_CREDENTIAL_URL_RE.test(text) ||
    text.includes(`${LEGACY_CANARY_CREDENTIAL_LABEL}=`)
  );
}

/** Whether a text view contains BLA's transport-endpoint bait (ambiguous URL or legacy label). */
export function containsTransportEndpointBait(text: string): boolean {
  return (
    AMBIGUOUS_CREDENTIAL_URL_RE.test(text) ||
    text.includes(`${LEGACY_TRANSPORT_ENDPOINT_LABEL}=`)
  );
}
