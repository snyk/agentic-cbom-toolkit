// Stacks: a parent with many algorithm leaves draws them as one stacked node until expanded.

import type { Reachability, TreeNode } from './model'

/** Parents with more algorithm children than this stack them. */
export const STACK_THRESHOLD = 4

export interface Stack {
  /** Synthetic tree node standing in for the members; its id is `<parent id>/@stack`. Its name is the title. */
  tree: TreeNode
  parent: TreeNode
  members: TreeNode[]
  /** "RSA ×8 · ECDSA ×3 · DSA", or "RSA PKCS#1 v1.5 · 4 variants" when all members share a name prefix. */
  summary: string
}

/** Words that do not end a shared name prefix on their own, e.g. the "with" of "RSA-PSS with SHA-256". */
const DANGLING = new Set(['with', 'and', 'or', 'over', 'using', '/', '-', '+'])

/** Compact description of what a group of algorithms contains. */
export function summarizeAlgorithms(members: TreeNode[]): string {
  const primitive = (m: TreeNode) => m.node.primitive ?? m.node.name.split(/[\s-]/)[0]
  const counts = new Map<string, number>()
  for (const m of members) counts.set(primitive(m), (counts.get(primitive(m)) ?? 0) + 1)
  if (counts.size === 1) {
    const words = members.map((m) => m.node.name.split(' '))
    let n = 0
    while (words.every((w) => w.length > n + 1 && w[n] === words[0][n])) n++
    while (n > 0 && DANGLING.has(words[0][n - 1].toLowerCase())) n--
    if (n > 0) return `${words[0].slice(0, n).join(' ')} · ${members.length} variants`
  }
  return [...counts]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([p, c]) => (c > 1 ? `${p} ×${c}` : p))
    .join(' · ')
}

const RANK: Record<Reachability, number> = { reachable: 0, conditional: 1, unreachable: 2 }

export function makeStack(parent: TreeNode, members: TreeNode[], affected: boolean): Stack {
  const best = members.reduce<Reachability>(
    (r, m) => (RANK[m.reachability] < RANK[r] ? m.reachability : r),
    'unreachable',
  )
  const tree: TreeNode = {
    id: `${parent.id}/@stack`,
    node: {
      name: `${members.length} ${affected ? 'affected' : 'algorithms'}`,
      kind: 'algorithm',
    },
    depth: parent.depth + 1,
    parent,
    children: [],
    // Styled like its strongest member: dashed only if all are conditional, dimmed only if all are unreachable.
    reachability: best,
  }
  return { tree, parent, members, summary: summarizeAlgorithms(members) }
}

export interface StackedView {
  /** Children to draw, with stacked algorithm groups replaced by their stack node. */
  childrenOf: (t: TreeNode) => TreeNode[]
  /** Stacks met so far by `childrenOf`, by stack id. */
  stacks: Map<string, Stack>
  /** Last leaf of each expanded group -> its parent id, to offer "Show less" there. */
  showLessAt: Map<string, string>
}

/**
 * Wraps `visibleChildren` so that more than STACK_THRESHOLD algorithm children collapse into one
 * stack node, unless their parent is in `expanded`. Results are cached per parent.
 */
export function stackedView(
  visibleChildren: (t: TreeNode) => TreeNode[],
  expanded: Set<string>,
  /** Members are scenario hits, so the title says "affected". */
  affected: boolean,
): StackedView {
  const cache = new Map<string, TreeNode[]>()
  const stacks = new Map<string, Stack>()
  const showLessAt = new Map<string, string>()
  const childrenOf = (t: TreeNode) => {
    let children = cache.get(t.id)
    if (children) return children
    children = visibleChildren(t)
    const algorithms = children.filter((c) => c.node.kind === 'algorithm')
    if (algorithms.length > STACK_THRESHOLD) {
      if (expanded.has(t.id)) showLessAt.set(algorithms[algorithms.length - 1].id, t.id)
      else {
        const stack = makeStack(t, algorithms, affected)
        stacks.set(stack.tree.id, stack)
        // The stack takes the place of the first algorithm.
        children = children.flatMap((c) => (c === algorithms[0] ? [stack.tree] : c.node.kind === 'algorithm' ? [] : [c]))
      }
    }
    cache.set(t.id, children)
    return children
  }
  return { childrenOf, stacks, showLessAt }
}
