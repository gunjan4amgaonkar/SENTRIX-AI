export type EntityType =
  | 'phone' | 'email' | 'upi' | 'bank_account' | 'ifsc'
  | 'domain' | 'url' | 'short_url' | 'ip' | 'org';
export type EntityClass = 'contact' | 'financial' | 'web' | 'impersonated';
export type Severity = 'LOW' | 'MEDIUM' | 'HIGH';

export interface Entity {
  id: string;                 // `${type}:${value}` — the dedup / graph key
  type: EntityType;
  cls: EntityClass;
  value: string;              // normalized canonical form (what matching uses)
  display: string;            // safe human display (web targets are DEFANGED)
  raw: string;                // first raw occurrence in the (normalized) text
  spans: [number, number][];  // occurrences in `AnalysisResult.text`
  count: number;
  confidence: number;         // 0..1 extractor confidence
  notes: string[];
  meta: Record<string, string>;
}
export interface AmbiguousEntity { raw: string; guess: EntityType | 'numeric_id'; reason: string; span: [number, number]; confidence: number }

export interface NormalizationReport { zeroWidthRemoved: number; obfuscatedChars: number; nfkcChanged: boolean; refanged: number; truncated: boolean; originalLength: number }
export interface ExtractionResult { text: string; entities: Entity[]; ambiguous: AmbiguousEntity[]; normalization: NormalizationReport }

export interface IndicatorHit {
  id: string; label: string; group: string; cat: string | null;
  points: number; evidence: string[]; why: string; spans: [number, number][];
  source: 'rule' | 'entity' | 'synergy' | 'legit';
}
export interface ScoreFactor { label: string; points: number; kind: 'indicator' | 'entity' | 'synergy' | 'legit' | 'floor' | 'intel'; ref?: string }
export interface ScoreResult {
  raw: number; total: number; severity: Severity; contentTotal: number;
  factors: ScoreFactor[]; breakdown: { group: string; points: number }[];
  floorApplied: string | null; confidence: number; confidenceReason: string;
}
export interface CategoryResult { id: string; label: string; votes: number; share: number }

// ---- case database --------------------------------------------------------
export interface DnaGene { gene: 'Lure' | 'Pressure' | 'Payment' | 'Delivery' | 'Impersonation'; value: string; label: string }
export interface Dna { code: string; genes: DnaGene[] }
export interface IncidentRecord {
  id: string; category: string; date: string; severity: Severity;
  message: string; entities: Partial<Record<EntityType, string[]>>;
  indicators: string[]; dna: Dna; origin: 'synthetic' | 'analyst';
  score?: number;
}
export interface SharedIdentifier { type: EntityType; value: string; display: string; weight: number; generic: boolean }
export interface IncidentMatch {
  incident: IncidentRecord; confidence: number; kind: 'identifier' | 'pattern';
  shared: SharedIdentifier[];
  pattern: { sameCategory: boolean; templateSimilarity: number; indicatorOverlap: number; sameDna: boolean };
  breakdown: { label: string; weight: number }[]; explanation: string;
}
export interface EntityHistory { entity: Entity; incidents: { id: string; category: string; date: string }[]; warning: string }

export interface Recommendations { user: string[]; investigator: string[] }
export interface AnalysisResult {
  id: string; createdAt: string; text: string; original: string;
  engine: { name: string; version: string; mode: 'deterministic-in-browser' | 'deterministic-server' };
  extraction: ExtractionResult; entities: Entity[]; ambiguous: AmbiguousEntity[];
  indicators: IndicatorHit[]; score: ScoreResult;
  category: { primary: CategoryResult; others: CategoryResult[] };
  matches: IncidentMatch[]; entityHistory: EntityHistory[]; matchWarnings: string[];
  dna: Dna; duplicateOf: string | null; clusterIds: string[];
  explanation: string[]; recommendations: Recommendations;
}
