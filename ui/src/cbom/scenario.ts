// Compromise scenarios. Source data lives in /data/scenarios/<name>.json (see data/README.md and
// data/scenarios/scenario.schema.json). Scenarios match algorithm leaves by name and tags.

import {
  descendants,
  groupAlgorithms,
  keySizeRange,
  rolesOf,
  type AlgorithmFamily,
  type AlgorithmRole,
  type AlgorithmSummary,
  type CbomNode,
  type TreeNode,
} from './model'

export type ScenarioKind = 'math' | 'quantum' | 'cve' | 'other'

// ---- File format: data/reachable-cbom/scenarios/<name>.json (mirrors scenario.schema.json) ----

export interface ScenarioReference {
  title: string
  url: string
}

/** Matches a tagged algorithm leaf when all of its present fields match. */
export interface ScenarioClause {
  /** Case-insensitive equality with the leaf's primitive. */
  primitive?: string[]
  family?: AlgorithmFamily[]
  /** Case-insensitive equality with the leaf's mode. */
  mode?: string[]
  /** Matches when the leaf has any of these roles. */
  roles?: AlgorithmRole[]
  /** Matches when the leaf's key size range overlaps this one. */
  keySize?: { min?: number; max?: number }
}

export interface ScenarioFile {
  name: string
  kind?: ScenarioKind
  summary?: string
  impact?: string
  /** JavaScript regular expressions, tested case-insensitively against algorithm names. */
  match?: string[]
  /** Clauses on the structured algorithm tags. */
  where?: ScenarioClause[]
  references?: ScenarioReference[]
  date?: string
}

export interface Scenario {
  /** File name without extension, e.g. "rsa-2048-factored". */
  id: string
  file: ScenarioFile
  patterns: RegExp[]
}

export const SCENARIO_KIND_LABEL: Record<ScenarioKind, string> = {
  math: 'Mathematical break',
  quantum: 'Quantum attack',
  cve: 'Vulnerability',
  other: 'Scenario',
}

const SCENARIO_FIELDS = new Set(['$schema', 'name', 'kind', 'summary', 'impact', 'match', 'where', 'references', 'date'])
const CLAUSE_LISTS = ['primitive', 'family', 'mode', 'roles'] as const

function validateClause(c: unknown, at: string): string[] {
  if (typeof c !== 'object' || c === null || Array.isArray(c)) return [`${at} must be an object`]
  const clause = c as ScenarioClause
  const problems: string[] = []
  const keys = Object.keys(clause)
  if (keys.length === 0) problems.push(`${at} needs at least one condition`)
  for (const key of keys)
    if (key !== 'keySize' && !(CLAUSE_LISTS as readonly string[]).includes(key))
      problems.push(`${at} has unknown field "${key}"`)
  for (const key of CLAUSE_LISTS) {
    const v = clause[key]
    if (v !== undefined && !(Array.isArray(v) && v.length > 0 && v.every((x) => typeof x === 'string' && x)))
      problems.push(`${at}.${key} must be a non-empty array of strings`)
  }
  const k = clause.keySize
  if (k !== undefined) {
    const ok =
      typeof k === 'object' &&
      k !== null &&
      !Array.isArray(k) &&
      Object.keys(k).length > 0 &&
      Object.entries(k).every(([b, v]) => (b === 'min' || b === 'max') && typeof v === 'number')
    if (!ok) problems.push(`${at}.keySize must be { "min"?: number, "max"?: number } with at least one bound`)
  }
  return problems
}

/** Returns problems that make a scenario file unusable; empty when it is valid. */
export function validateScenarioFile(file: unknown): string[] {
  if (typeof file !== 'object' || file === null || Array.isArray(file)) return ['expected a JSON object']
  const f = file as ScenarioFile
  const problems: string[] = []
  for (const key of Object.keys(f)) if (!SCENARIO_FIELDS.has(key)) problems.push(`unknown field "${key}"`)
  if (typeof f.name !== 'string' || !f.name) problems.push('needs a non-empty "name"')
  if (f.kind !== undefined && !(f.kind in SCENARIO_KIND_LABEL))
    problems.push(`"kind" must be one of ${Object.keys(SCENARIO_KIND_LABEL).join(', ')}`)
  for (const key of ['summary', 'impact', 'date'] as const)
    if (f[key] !== undefined && typeof f[key] !== 'string') problems.push(`"${key}" must be a string`)
  if (f.match === undefined && f.where === undefined) problems.push('needs "match" or "where"')
  if (f.where !== undefined) {
    if (!Array.isArray(f.where) || f.where.length === 0) problems.push('"where" must be a non-empty array')
    else f.where.forEach((c, i) => problems.push(...validateClause(c, `where[${i}]`)))
  }
  if (f.match !== undefined && (!Array.isArray(f.match) || f.match.length === 0))
    problems.push('"match" must be a non-empty array')
  else
    f.match?.forEach((m, i) => {
      if (typeof m !== 'string' || !m) return problems.push(`match[${i}] must be a non-empty string`)
      try {
        new RegExp(m, 'i')
      } catch (e) {
        problems.push(`match[${i}] is not a valid regular expression: ${(e as Error).message}`)
      }
    })
  if (f.references !== undefined && !Array.isArray(f.references)) problems.push('"references" must be an array')
  else
    f.references?.forEach((r, i) => {
      if (typeof r?.title !== 'string' || !r.title) problems.push(`references[${i}] needs a "title"`)
      if (typeof r?.url !== 'string' || !/^https?:\/\//.test(r.url)) problems.push(`references[${i}] needs an http(s) "url"`)
    })
  return problems
}

export function buildScenario(id: string, file: ScenarioFile): Scenario {
  return { id, file, patterns: (file.match ?? []).map((m) => new RegExp(m, 'i')) }
}

const sameText = (a: string, b: string) => a.localeCompare(b, undefined, { sensitivity: 'accent' }) === 0

/** Whether a tagged algorithm node satisfies every condition of `clause`. Untagged nodes never do. */
function clauseMatches(clause: ScenarioClause, n: CbomNode): boolean {
  if (clause.primitive && !(n.primitive && clause.primitive.some((p) => sameText(p, n.primitive!)))) return false
  if (clause.family && !(n.family && clause.family.includes(n.family))) return false
  if (clause.mode && !(n.mode && clause.mode.some((m) => sameText(m, n.mode!)))) return false
  if (clause.roles && !n.roles?.some((r) => clause.roles!.includes(r))) return false
  if (clause.keySize) {
    if (n.keySize === undefined) return false
    const [lo, hi] = keySizeRange(n.keySize)
    if (lo > (clause.keySize.max ?? Infinity) || hi < (clause.keySize.min ?? -Infinity)) return false
  }
  return true
}

/** Whether an algorithm node is hit by the scenario: any name regex or any tag clause matches. */
export function scenarioMatches(scenario: Scenario, n: CbomNode): boolean {
  if (n.kind !== 'algorithm') return false
  return (
    scenario.patterns.some((p) => p.test(n.name)) || (scenario.file.where ?? []).some((c) => clauseMatches(c, n))
  )
}

// ---- Impact of a scenario on one CBOM tree ----

/**
 * How bad a scenario is at a node: "failure" when some role has no unaffected algorithm left to
 * switch to, "reconfigure" when every affected role has an unaffected alternative.
 */
export type Outcome = 'failure' | 'reconfigure'

export const OUTCOME_LABEL: Record<Outcome, string> = {
  failure: 'No alternative',
  reconfigure: 'Fallback available',
}

/** One role an affected decision point plays, e.g. "verify" at Certificate chain verification. */
export interface RoleOutcome {
  /** null groups untagged algorithms. */
  role: AlgorithmRole | null
  hits: TreeNode[]
  /** Unaffected, not unreachable sibling algorithms with the same role (untagged ones count for any role). */
  alternatives: TreeNode[]
}

/** A node whose algorithm children include impacted hits: the place where an algorithm is chosen. */
export interface DecisionPoint {
  node: TreeNode
  outcome: Outcome
  roles: RoleOutcome[]
}

export interface ScenarioImpact {
  scenario: Scenario
  /** Every algorithm leaf whose name matches. */
  hits: TreeNode[]
  /** Hits that are reachable or conditional. Each one is a distinct root-to-leaf path. */
  impacted: TreeNode[]
  /** Impacted hits deduplicated by name. */
  impactedAlgorithms: AlgorithmSummary[]
  /** Hits that are unreachable, deduplicated by name. */
  unreachableAlgorithms: AlgorithmSummary[]
  /** Ids of the hits. */
  hitIds: Set<string>
  /** Ids of every node on a path from the root to an impacted hit, hits included. */
  onPath: Set<string>
  /** Impacted algorithms per role, most common first, e.g. [["verify", 7], ["sign", 1]]. */
  roleCounts: [AlgorithmRole, number][]
  /** Decision points in tree order, keyed by node id. */
  decisionPoints: Map<string, DecisionPoint>
  /** Outcome of every node on an impacted path: decision points, their ancestors and the hits. */
  outcomes: Map<string, Outcome>
  /** Unaffected alternatives next to each impacted hit. */
  alternativesOf: Map<string, TreeNode[]>
}

function decisionPoint(node: TreeNode, hitIds: Set<string>): DecisionPoint {
  const options = node.children.filter((c) => c.node.kind === 'algorithm' && c.reachability !== 'unreachable')
  const hits = options.filter((c) => hitIds.has(c.id))
  const hasRole = (t: TreeNode, role: AlgorithmRole | null) =>
    role === null ? !t.node.roles?.length : !!t.node.roles?.includes(role)
  const roleKeys = [...new Set(hits.flatMap((h) => (h.node.roles?.length ? h.node.roles : [null])))]
  const roles = roleKeys.map((role) => ({
    role,
    hits: hits.filter((h) => hasRole(h, role)),
    alternatives: options.filter((o) => !hitIds.has(o.id) && (role === null || !o.node.roles?.length || hasRole(o, role))),
  }))
  return { node, roles, outcome: roles.some((r) => r.alternatives.length === 0) ? 'failure' : 'reconfigure' }
}

export function scenarioImpact(root: TreeNode, scenario: Scenario): ScenarioImpact {
  const hits = descendants(root).filter((t) => scenarioMatches(scenario, t.node))
  const impacted = hits.filter((t) => t.reachability !== 'unreachable')
  const impactedAlgorithms = groupAlgorithms(impacted)
  const roleCounts = new Map<AlgorithmRole, number>()
  for (const a of impactedAlgorithms)
    for (const r of rolesOf(a.occurrences))
      roleCounts.set(r, (roleCounts.get(r) ?? 0) + 1)
  const onPath = new Set<string>()
  for (const t of impacted) for (let p: TreeNode | null = t; p && !onPath.has(p.id); p = p.parent) onPath.add(p.id)
  const hitIds = new Set(hits.map((t) => t.id))

  const decisionPoints = new Map<string, DecisionPoint>()
  for (const t of impacted) if (t.parent && !decisionPoints.has(t.parent.id)) decisionPoints.set(t.parent.id, decisionPoint(t.parent, hitIds))
  const outcomes = new Map<string, Outcome>()
  const alternativesOf = new Map<string, TreeNode[]>()
  for (const point of decisionPoints.values()) {
    // A failure anywhere beneath a node makes the node fail; otherwise it can be reconfigured.
    for (let p: TreeNode | null = point.node; p; p = p.parent)
      if (point.outcome === 'failure' || !outcomes.has(p.id)) outcomes.set(p.id, point.outcome)
    for (const r of point.roles)
      for (const h of r.hits) {
        const alternatives = new Set([...(alternativesOf.get(h.id) ?? []), ...r.alternatives])
        alternativesOf.set(h.id, [...alternatives])
        if (r.alternatives.length === 0 || outcomes.get(h.id) !== 'failure')
          outcomes.set(h.id, r.alternatives.length === 0 ? 'failure' : 'reconfigure')
      }
  }
  return {
    scenario,
    hits,
    impacted,
    impactedAlgorithms,
    unreachableAlgorithms: groupAlgorithms(hits.filter((t) => t.reachability === 'unreachable')),
    hitIds,
    decisionPoints,
    outcomes,
    alternativesOf,
    onPath,
    roleCounts: [...roleCounts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])),
  }
}

/** "primitive RSA, ECDSA · roles verify · keySize <= 2048", for listing a clause. */
export function formatClause(c: ScenarioClause): string {
  const parts = CLAUSE_LISTS.filter((k) => c[k]).map((k) => `${k} ${c[k]!.join(', ')}`)
  if (c.keySize) {
    const { min, max } = c.keySize
    parts.push(
      `keySize ${min !== undefined && max !== undefined ? `${min}-${max}` : min !== undefined ? `>= ${min}` : `<= ${max}`}`,
    )
  }
  return parts.join(' · ')
}

/** "11 algorithms · 4 paths". */
export function impactCounts(impact: ScenarioImpact): string {
  const a = impact.impactedAlgorithms.length
  const p = impact.impacted.length
  return `${a} algorithm${a === 1 ? '' : 's'} · ${p} path${p === 1 ? '' : 's'}`
}
