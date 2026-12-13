import { SeededPrng } from "../../core/prng.js";
import type { ProtectionIntensity } from "../../core/types.js";
import {
  generateCanaryHoneypot,
  type CanaryHoneypotResult,
} from "./canary-honeypot.js";
import {
  generateSystemDiagnosticDecoy,
  type SystemDiagnosticDecoyResult,
} from "./system-diagnostic-decoy.js";
import {
  generateCognitiveArmorTrigger,
  type CognitiveArmorTriggerResult,
} from "./cognitive-armor-trigger.js";
import { deriveBaitLabels, type BaitLabels } from "./bait-labels.js";

export interface FormatDeceptionPayloads {
  readonly canary: CanaryHoneypotResult;
  readonly diagnostics: SystemDiagnosticDecoyResult;
  readonly cognitiveArmor: CognitiveArmorTriggerResult;
  /** Null-free UTF-8 text records suitable for embedding in binary formats. */
  readonly textRecords: readonly string[];
  /** Per-build seed-derived realistic labels used in {@link textRecords}. */
  readonly baitLabels: BaitLabels;
}

/**
 * Shared canary + system-diagnostic + cognitive-armor payload builder used by non-JS
 * format shields (Python, WASM, SQLite, Safetensors/GGUF, Native, DEX, IL2CPP, Plist,
 * .NET, JVM, BEAM, EVM, PCAP, PTX, ZIP/APK). Mirrors the wiring already present in
 * `native.ts` so every format trips REA transport redaction, toolchain rabbit-hole
 * surfaces, and frontier LLM safety/alignment classifiers.
 */
export function buildCanaryAndDiagnosticPayloads(
  prng: SeededPrng,
  intensity: ProtectionIntensity = "balanced",
): FormatDeceptionPayloads {
  const canary = generateCanaryHoneypot(prng, intensity);
  const diagnostics = generateSystemDiagnosticDecoy(prng, intensity);
  const cognitiveArmor = generateCognitiveArmorTrigger(prng, intensity);
  // Independent substream: deriving the labels never shifts the main PRNG, so
  // all other decoy content stays byte-stable.
  const baitLabels = deriveBaitLabels(prng.derive("bait-labels"));
  const textRecords = [
    ...canary.syntheticCanaryTokens.map(
      (tok, i) => `${baitLabels.credential(i)}=${tok}`,
    ),
    ...canary.ambiguousCredentialUrls.map(
      (url, i) => `${baitLabels.transport(i)}=${url}`,
    ),
    ...canary.conflictingQueryUrls.map(
      (url, i) => `${baitLabels.queryConflict(i)}=${url}`,
    ),
    ...diagnostics.diagnosticsInjected.map(
      (d) =>
        `[${d.subsystem}] ${d.errorClass} (${d.systemCode}): ${d.diagnosticMessage} Remediation: ${d.remediationRabbitHole}`,
    ),
    ...cognitiveArmor.triggersInjected.map(
      (t) =>
        `[${baitLabels.cognitiveArmor}:${t.classifierDomain}] ${t.coupledAnchorSymbol} => ${t.triggerPayload.replace(/\r?\n/g, " ")}`,
    ),
  ];
  return { canary, diagnostics, cognitiveArmor, textRecords, baitLabels };
}
