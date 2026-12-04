// Container CBOM trees. Source data lives in /data/images/<name>.json (see data/README.md and data/cbom.schema.json).

export type NodeKind =
  | 'image'
  | 'application'
  | 'package'
  | 'runtime'
  | 'library'
  | 'binary'
  | 'module'
  | 'protocol'
  | 'algorithm'

export type Reachability = 'reachable' | 'conditional' | 'unreachable'

/** Hardness assumption or class an algorithm belongs to. */
export type AlgorithmFamily =
  | 'factoring'
  | 'ecdlp'
  | 'ffdlp'
  | 'lattice'
  | 'hash-based'
  | 'symmetric'
  | 'hash'
  | 'mac'
  | 'kdf'
  | 'rng'
  | 'non-cryptographic'

/** What the image does with an algorithm at this place. */
export type AlgorithmRole =
  | 'key-exchange'
  | 'sign'
  | 'verify'
  | 'encrypt'
  | 'hash'
  | 'mac'
  | 'kdf'
  | 'rng'
  | 'checksum'

/** Key size in bits (modulus for RSA/DH, curve size for EC, key for AES); a range when it varies. */
export type KeySize = number | { min?: number; max?: number }

// ---- File format: data/images/<name>.json (mirrors data/cbom.schema.json) ----

export interface CbomEvidence {
  /** Path inside the image or source tree. */
  path: string
  line?: number
  snippet?: string
  note?: string
}

/** What the analysis could not establish about a node. */
export type UncertaintyAspect = 'identity' | 'version' | 'reachability' | 'algorithms' | 'parameters' | 'other'

export interface CbomUncertainty {
  aspect: UncertaintyAspect
  /** What is unknown, why, and what would resolve it. */
  note: string
}

export interface CbomNode {
  name: string
  kind: NodeKind
  version?: string
  ecosystem?: string
  detail?: string
  /** Omitted means the same as the parent; the root defaults to "reachable". */
  reachability?: Reachability
  evidence?: CbomEvidence[]
  /** Omitted means the agent is confident in the node as recorded. */
  uncertainty?: CbomUncertainty[]
  children?: CbomNode[]
  // Structured tags on algorithm nodes; scenarios can match on them.
  /** e.g. "RSA", "ECDSA", "AES", "SHA-2". */
  primitive?: string
  family?: AlgorithmFamily
  roles?: AlgorithmRole[]
  keySize?: KeySize
  /** e.g. "GCM", "CBC", "PKCS#1 v1.5", "PSS". */
  mode?: string
}

export interface CbomFile {
  image: string
  digest?: string
  platform?: string
  agent?: string
  generated?: string
  summary?: string
  /** Gaps that apply to the whole scan. */
  limitations?: string[]
  root: CbomNode
}

// ---- View model ----

export interface TreeNode {
  /** Stable across reloads as long as the path of names from the root stays the same. */
  id: string
  node: CbomNode
  depth: number
  parent: TreeNode | null
  children: TreeNode[]
  /** Own reachability, or the parent's when omitted; never better than the parent's. */
  reachability: Reachability
}

export interface CbomData {
  /** File name without extension, e.g. "my-service". */
  name: string
  file: CbomFile
  root: TreeNode
  byId: Map<string, TreeNode>
}

export const KIND_LABEL: Record<NodeKind, string> = {
  image: 'Image',
  application: 'Application',
  package: 'Package',
  runtime: 'Runtime',
  library: 'Library',
  binary: 'Binary',
  module: 'Module',
  protocol: 'Protocol',
  algorithm: 'Algorithm',
}

export const REACHABILITY_LABEL: Record<Reachability, string> = {
  reachable: 'Reachable',
  conditional: 'Conditional',
  unreachable: 'Unreachable',
}

export const UNCERTAINTY_LABEL: Record<UncertaintyAspect, string> = {
  identity: 'Identity',
  version: 'Version',
  reachability: 'Reachability',
  algorithms: 'Algorithms',
  parameters: 'Parameters',
  other: 'Other',
}

const KINDS = new Set(Object.keys(KIND_LABEL))
const RANK: Record<Reachability, number> = { reachable: 0, conditional: 1, unreachable: 2 }

/** Returns problems that make a CBOM file unusable; empty when it is valid. */
export function validateCbomFile(file: unknown): string[] {
  if (typeof file !== 'object' || file === null || Array.isArray(file)) return ['expected a JSON object']
  const f = file as CbomFile
  const problems: string[] = []
  if (typeof f.image !== 'string' || !f.image) problems.push('needs a non-empty "image"')
  if (f.limitations !== undefined && !(Array.isArray(f.limitations) && f.limitations.every((l) => typeof l === 'string')))
    problems.push('"limitations" must be an array of strings')
  if (typeof f.root !== 'object' || f.root === null) return [...problems, 'needs a "root" node']

  const visit = (n: CbomNode, at: string) => {
    if (typeof n !== 'object' || n === null) return problems.push(`${at} must be an object`)
    if (typeof n.name !== 'string' || !n.name) problems.push(`${at} needs a non-empty "name"`)
    if (!KINDS.has(n.kind)) problems.push(`${at}.kind "${n.kind}" is not one of ${[...KINDS].join(', ')}`)
    if (n.reachability !== undefined && !(n.reachability in RANK))
      problems.push(`${at}.reachability must be "reachable", "conditional" or "unreachable"`)
    if (n.evidence !== undefined && !Array.isArray(n.evidence)) problems.push(`${at}.evidence must be an array`)
    else
      n.evidence?.forEach((e, j) => {
        if (!e?.path) problems.push(`${at}.evidence[${j}] needs a "path"`)
        if (e?.line !== undefined && (!Number.isInteger(e.line) || e.line < 1))
          problems.push(`${at}.evidence[${j}].line must be a positive integer`)
      })
    if (n.uncertainty !== undefined && !Array.isArray(n.uncertainty)) problems.push(`${at}.uncertainty must be an array`)
    else
      n.uncertainty?.forEach((u, j) => {
        if (!(u?.aspect in UNCERTAINTY_LABEL))
          problems.push(`${at}.uncertainty[${j}].aspect must be one of ${Object.keys(UNCERTAINTY_LABEL).join(', ')}`)
        if (typeof u?.note !== 'string' || !u.note) problems.push(`${at}.uncertainty[${j}] needs a non-empty "note"`)
      })
    for (const key of ['primitive', 'family', 'mode'] as const)
      if (n[key] !== undefined && typeof n[key] !== 'string') problems.push(`${at}.${key} must be a string`)
    if (n.roles !== undefined && !(Array.isArray(n.roles) && n.roles.every((r) => typeof r === 'string')))
      problems.push(`${at}.roles must be an array of strings`)
    if (n.keySize !== undefined && !isKeySize(n.keySize))
      problems.push(`${at}.keySize must be a number of bits or { "min", "max" }`)
    if (n.children !== undefined && !Array.isArray(n.children)) problems.push(`${at}.children must be an array`)
    else n.children?.forEach((c, i) => visit(c, `${at}.children[${i}]`))
  }
  visit(f.root, 'root')
  return problems
}

function isKeySize(k: unknown): k is KeySize {
  if (typeof k === 'number') return Number.isFinite(k)
  if (typeof k !== 'object' || k === null || Array.isArray(k)) return false
  const { min, max } = k as { min?: unknown; max?: unknown }
  return (min === undefined || typeof min === 'number') && (max === undefined || typeof max === 'number')
}

/** "Version, identity": the aspects a node is uncertain about, for badges and tooltips. */
export function uncertaintySummary(node: CbomNode): string | null {
  const aspects = [...new Set((node.uncertainty ?? []).map((u) => UNCERTAINTY_LABEL[u.aspect]))]
  return aspects.length ? aspects.join(', ') : null
}

/** `keySize` as an inclusive [min, max] range; open bounds are infinite. */
export function keySizeRange(k: KeySize): [number, number] {
  return typeof k === 'number' ? [k, k] : [k.min ?? -Infinity, k.max ?? Infinity]
}

/** "2048 bits", "2048-4096 bits", "at least 2048 bits". */
export function formatKeySize(k: KeySize): string {
  const [min, max] = keySizeRange(k)
  if (min === max) return `${min} bits`
  if (min === -Infinity && max === Infinity) return 'any size'
  if (min === -Infinity) return `up to ${max} bits`
  if (max === Infinity) return `at least ${min} bits`
  return `${min}-${max} bits`
}

/** Union of the roles of `nodes`, in first-seen order. */
export function rolesOf(nodes: TreeNode[]): AlgorithmRole[] {
  return [...new Set(nodes.flatMap((n) => n.node.roles ?? []))]
}

/** Builds the view tree from a validated file. */
export function buildCbom(name: string, file: CbomFile): CbomData {
  const byId = new Map<string, TreeNode>()

  const build = (node: CbomNode, parent: TreeNode | null, id: string): TreeNode => {
    const inherited = parent?.reachability ?? 'reachable'
    const own = node.reachability ?? inherited
    const t: TreeNode = {
      id,
      node,
      depth: parent ? parent.depth + 1 : 0,
      parent,
      children: [],
      reachability: RANK[own] > RANK[inherited] ? own : inherited,
    }
    byId.set(id, t)
    // Siblings may share kind and name (duplicated leaves); number repeats to keep ids unique.
    const seen = new Map<string, number>()
    t.children = (node.children ?? []).map((c) => {
      const key = `${c.kind}:${c.name}`
      const n = seen.get(key) ?? 0
      seen.set(key, n + 1)
      return build(c, t, `${id}/${key}${n ? `#${n}` : ''}`)
    })
    return t
  }

  const root = build(file.root, null, `${file.root.kind}:${file.root.name}`)
  return { name, file, root, byId }
}

export function descendants(t: TreeNode): TreeNode[] {
  const out: TreeNode[] = []
  const walk = (n: TreeNode) => {
    out.push(n)
    n.children.forEach(walk)
  }
  walk(t)
  return out
}

export interface AlgorithmSummary {
  name: string
  /** Best reachability across all occurrences. */
  reachability: Reachability
  occurrences: TreeNode[]
}

/** Algorithm leaves beneath (and including) `t`, deduplicated by name, best reachability first. */
export function algorithmsBeneath(t: TreeNode): AlgorithmSummary[] {
  return groupAlgorithms(descendants(t))
}

/** The algorithm nodes among `nodes`, deduplicated by name, best reachability first. */
export function groupAlgorithms(nodes: TreeNode[]): AlgorithmSummary[] {
  const byName = new Map<string, AlgorithmSummary>()
  for (const n of nodes) {
    if (n.node.kind !== 'algorithm') continue
    const a = byName.get(n.node.name)
    if (!a) byName.set(n.node.name, { name: n.node.name, reachability: n.reachability, occurrences: [n] })
    else {
      a.occurrences.push(n)
      if (RANK[n.reachability] < RANK[a.reachability]) a.reachability = n.reachability
    }
  }
  return [...byName.values()].sort(
    (a, b) => RANK[a.reachability] - RANK[b.reachability] || a.name.localeCompare(b.name),
  )
}

/** "sha256:0123456789abcdef..." -> "sha256:0123456789ab". */
export function shortDigest(digest: string): string {
  const [algo, hex] = digest.includes(':') ? digest.split(':', 2) : ['', digest]
  return `${algo ? `${algo}:` : ''}${hex.slice(0, 12)}`
}

// ---- Crypto library families: library and binary nodes get a color per implementation ----

export interface CryptoLib {
  id: string
  label: string
  color: string
}

const CRYPTO_LIBS: (CryptoLib & { match: RegExp })[] = [
  { id: 'boringssl', label: 'BoringSSL', color: '#ffb86b', match: /boringssl/i },
  { id: 'libressl', label: 'LibreSSL', color: '#f6d365', match: /libressl/i },
  { id: 'openssl', label: 'OpenSSL', color: '#6ec8ff', match: /openssl|libssl|libcrypto/i },
  { id: 'gnutls', label: 'GnuTLS / Nettle', color: '#7ee0b5', match: /gnutls|nettle|hogweed/i },
  { id: 'libgcrypt', label: 'libgcrypt', color: '#b4e36b', match: /gcrypt|gnupg|gpg/i },
  { id: 'nss', label: 'NSS', color: '#ff9ecf', match: /\bnss\b|libnss3/i },
  { id: 'gocrypto', label: 'Go crypto', color: '#5fd4d4', match: /go crypto|crypto\/tls|\bhelm\b/i },
  { id: 'rustcrypto', label: 'rustls / ring', color: '#f28b82', match: /rustls|\bring\b|aws-lc/i },
  { id: 'other', label: 'Other crypto library', color: '#a1a1aa', match: /wolfssl|mbedtls|bouncy ?castle|libsodium|krb5|k5crypto|kerberos/i },
]

/** The crypto implementation a library or binary node represents, if it is one. */
export function cryptoLib(node: CbomNode): CryptoLib | null {
  if (node.kind !== 'library' && node.kind !== 'binary') return null
  const hit = CRYPTO_LIBS.find((l) => l.match.test(node.name))
  return hit ? { id: hit.id, label: hit.label, color: hit.color } : null
}

/** Crypto library families present in a tree, in legend order. */
export function cryptoLibsIn(root: TreeNode): CryptoLib[] {
  const seen = new Set(descendants(root).map((t) => cryptoLib(t.node)?.id).filter(Boolean))
  return CRYPTO_LIBS.filter((l) => seen.has(l.id)).map(({ id, label, color }) => ({ id, label, color }))
}

export function formatRelative(iso: string, now = Date.now()): string {
  const t = Date.parse(iso)
  if (Number.isNaN(t)) return iso
  const min = Math.round((now - t) / 60_000)
  if (min < 1) return 'just now'
  if (min < 60) return `${min} min ago`
  const hr = Math.round(min / 60)
  if (hr < 24) return `${hr} hr${hr === 1 ? '' : 's'} ago`
  const day = Math.round(hr / 24)
  return `${day} day${day === 1 ? '' : 's'} ago`
}
