import { cluster, hierarchy, tree, type HierarchyPointNode } from 'd3-hierarchy'
import type { TreeNode } from './model'

export const NODE_HEIGHT = 44
export const SCENARIO_NODE_WIDTH = 260
export const SCENARIO_NODE_HEIGHT = 64
/** Columns grow to their longest label up to this width; longer labels wrap onto two lines. */
const MAX_NODE_WIDTH = 340
const MIN_NODE_WIDTH = 180
/** Extra height of a node whose name wraps onto a second line (.cbom-node-name line-height). */
const NAME_LINE_HEIGHT = 17
const ROW_GAP = 14
export const COLUMN_GAP = 72
/** Space between the leaf column and the vertical bus that collects the scenario edges. */
const BUS_GAP = 48
/** Space between the bus and the scenario node. */
const SCENARIO_GAP = 72

// Fonts and box metrics, mirroring .cbom-node in cbom.css.
const FONT_NAME = '500 13px "Geist Variable", "Geist", system-ui, -apple-system, sans-serif'
const FONT_ALGORITHM = '500 12px "Geist Mono Variable", "Geist Mono", ui-monospace, monospace'
const FONT_SUBLINE = '400 11px "Geist Mono Variable", "Geist Mono", ui-monospace, monospace'
/** Outcome chips ("No alternative"). */
export const FONT_CHIP = '500 11px "Geist Variable", "Geist", system-ui, -apple-system, sans-serif'
export const FONT_TOGGLE = '400 11px "Geist Variable", "Geist", system-ui, -apple-system, sans-serif'
/** Borders, paddings, icon and gaps around the label of a card node. */
const CARD_CHROME = 2 + 6 + 30 + 8 + 6
/** The same for algorithm pills, whose label also has 8px right padding. */
const PILL_CHROME = 2 + 6 + 26 + 8 + 8 + 6
/** Toggle button without its count: borders, paddings, gap and chevron, plus the gap before it. */
const TOGGLE_CHROME = 2 + 7 + 4 + 1 + 12 + 8
/** The uncertainty badge: a 13px icon plus the 8px flex gap. */
const UNCERTAIN_CHROME = 13 + 8
/** Rounding slack so the measured text never ellipsizes by a fraction of a pixel. */
const SLACK = 2

export type Point = { x: number; y: number }

export interface NodeBox extends Point {
  width: number
  height: number
  /** Lines the name takes: 2 when it is wrapped (and clamped). */
  lines: 1 | 2
}

export interface TreeLayout {
  boxes: Map<string, NodeBox>
  /** Right edge of the aligned algorithm leaf column; only set when leaves are aligned. */
  leafRight?: number
}

export interface LayoutOptions {
  /** Children to draw when expanded; defaults to all. */
  childrenOf?: (t: TreeNode) => TreeNode[]
  /** Put every algorithm leaf in one final column (dendrogram), e.g. for scenario edges. */
  alignLeaves?: boolean
  /** Extra lines shown under an algorithm's name (e.g. its roles), which count towards its width. */
  sublinesOf?: (t: TreeNode) => string[]
  /** Number on a node's expand toggle; defaults to the number of children drawn. */
  childCountOf?: (t: TreeNode) => number
  /** Room for extra controls or badges a node shows, in px. */
  extraWidthOf?: (t: TreeNode) => number
  /** Extra height, e.g. for the layers behind a stack, in px. */
  extraHeightOf?: (t: TreeNode) => number
}

let context: CanvasRenderingContext2D | null = null
const widthCache = new Map<string, number>()

export function textWidth(text: string, font: string): number {
  const key = `${font}|${text}`
  let w = widthCache.get(key)
  if (w === undefined) {
    context ??= document.createElement('canvas').getContext('2d')
    if (!context) return text.length * 7
    context.font = font
    w = context.measureText(text).width
    widthCache.set(key, w)
  }
  return w
}

/** Forget measured text, e.g. once web fonts have loaded and replaced the fallback metrics. */
export function resetTextMeasurements() {
  widthCache.clear()
}

/**
 * Lines `text` takes when greedily wrapped at spaces into `width`, capped at 2. A single word wider
 * than `width` also counts as 2; wrapped names break anywhere (see .cbom-node.wrapped).
 */
function lineCount(text: string, font: string, width: number): 1 | 2 {
  let line = ''
  for (const word of text.split(' ')) {
    const next = line ? `${line} ${word}` : word
    if (textWidth(next, font) > width) return 2
    line = next
  }
  return 1
}

interface Measured {
  /** Width that fits the whole label on one line. */
  natural: number
  chrome: number
  /** Width of extra controls and chips, which do not count against MAX_NODE_WIDTH. */
  extra: number
  font: string
}

function measure(t: TreeNode, childCount: number, sublines: string[], extra: number): Measured {
  const { node } = t
  const algorithm = node.kind === 'algorithm'
  const font = algorithm ? FONT_ALGORITHM : FONT_NAME
  const label = Math.max(
    textWidth(node.name, font),
    node.version ? textWidth(node.version, FONT_SUBLINE) : 0,
    ...sublines.map((l) => textWidth(l, FONT_SUBLINE)),
  )
  const chrome =
    (algorithm ? PILL_CHROME : CARD_CHROME) +
    (childCount > 0 ? TOGGLE_CHROME + textWidth(String(childCount), FONT_TOGGLE) : 0) +
    (node.uncertainty?.length ? UNCERTAIN_CHROME : 0) +
    extra
  return { natural: Math.ceil(chrome + label + SLACK), chrome, extra, font }
}

/**
 * Tidy left-to-right tree layout of the expanded part of the tree. Each depth column is as wide as
 * its widest node (clamped); nodes whose names do not fit wrap onto two lines and grow taller.
 * Returns the box of every visible node; collapsed subtrees and nodes `childrenOf` leaves out are skipped.
 */
export function computeTreeLayout(
  root: TreeNode,
  collapsed: Set<string>,
  {
    childrenOf = (t) => t.children,
    alignLeaves = false,
    sublinesOf,
    extraWidthOf = () => 0,
    extraHeightOf = () => 0,
    childCountOf = (t) => childrenOf(t).length,
  }: LayoutOptions = {},
): TreeLayout {
  const h = hierarchy(root, (t) => (collapsed.has(t.id) ? [] : childrenOf(t)))

  const measured = new Map<string, Measured & { width: number; lines: 1 | 2; height: number }>()
  h.each((d) => {
    const t = d.data
    const m = measure(
      t,
      childCountOf(t),
      t.node.kind === 'algorithm' ? (sublinesOf?.(t) ?? []) : [],
      extraWidthOf(t),
    )
    // The cap applies to the label, so chips and controls never squeeze it further.
    const max = MAX_NODE_WIDTH + m.extra
    const lines = m.natural > max ? lineCount(t.node.name, m.font, max - m.chrome - SLACK) : 1
    measured.set(t.id, {
      ...m,
      width: Math.min(m.natural, max),
      lines,
      height: NODE_HEIGHT + (lines - 1) * NAME_LINE_HEIGHT + extraHeightOf(t),
    })
  })
  const heightOf = (d: HierarchyPointNode<TreeNode>) => measured.get(d.data.id)!.height

  // d3 lays trees out top-down with a unit node size; separation carries the real row spacing.
  // With aligned leaves, cluster gives every leaf its own row so leaves from different depths never collide.
  const cousinGap = 0.4 * (NODE_HEIGHT + ROW_GAP)
  ;(alignLeaves ? cluster<TreeNode>() : tree<TreeNode>())
    .nodeSize([1, 1])
    .separation(
      (a, b) =>
        (heightOf(a as HierarchyPointNode<TreeNode>) + heightOf(b as HierarchyPointNode<TreeNode>)) / 2 +
        ROW_GAP +
        (a.parent === b.parent ? 0 : cousinGap),
    )(h)
  const laid = h as HierarchyPointNode<TreeNode>

  const inLeafColumn = (t: TreeNode) => alignLeaves && t.node.kind === 'algorithm'

  // Column widths per depth, and of the aligned leaf column.
  const columnWidth: number[] = []
  let leafWidth = 0
  laid.each((d) => {
    const w = measured.get(d.data.id)!.width
    if (inLeafColumn(d.data)) leafWidth = Math.max(leafWidth, w)
    else columnWidth[d.depth] = Math.max(columnWidth[d.depth] ?? 0, w)
  })
  const columnLeft: number[] = []
  let right = 0
  for (let depth = 0, x = 0; depth < columnWidth.length; depth++) {
    columnLeft[depth] = x
    if (columnWidth[depth] === undefined) continue
    columnWidth[depth] = Math.max(MIN_NODE_WIDTH, columnWidth[depth])
    right = x + columnWidth[depth]
    x = right + COLUMN_GAP
  }
  const leafLeft = right + COLUMN_GAP

  const boxes = new Map<string, NodeBox>()
  laid.each((d) => {
    const m = measured.get(d.data.id)!
    const algorithm = d.data.node.kind === 'algorithm'
    const leaf = inLeafColumn(d.data)
    // Cards fill their column; algorithm pills keep their own width, except in the aligned leaf
    // column, where equal widths let every scenario edge start from the same x.
    const width = leaf ? leafWidth : algorithm ? m.width : columnWidth[d.depth]
    boxes.set(d.data.id, {
      x: leaf ? leafLeft : columnLeft[d.depth],
      y: d.x - m.height / 2,
      width,
      height: m.height,
      lines: m.lines,
    })
  })
  return { boxes, leafRight: alignLeaves && leafWidth > 0 ? leafLeft + leafWidth : undefined }
}

/** Right edge of the laid-out tree. */
function rightEdge(boxes: Map<string, NodeBox>): number {
  let right = 0
  for (const b of boxes.values()) right = Math.max(right, b.x + b.width)
  return right
}

/** x of the vertical bus that collects the edges from the leaves to the scenario node. */
export function scenarioBusX(layout: TreeLayout): number {
  return (layout.leafRight ?? rightEdge(layout.boxes)) + BUS_GAP
}

/**
 * Top-left corner of the scenario node: right of the bus, vertically centered on the `focus`
 * nodes (or on the whole tree when none of them is laid out).
 */
export function scenarioNodePosition(layout: TreeLayout, focus: string[]): Point {
  const all = [...layout.boxes.values()]
  const focused = focus.map((id) => layout.boxes.get(id)).filter((b): b is NodeBox => !!b)
  let min = Infinity
  let max = -Infinity
  for (const b of focused.length ? focused : all) {
    min = Math.min(min, b.y + b.height / 2)
    max = Math.max(max, b.y + b.height / 2)
  }
  const center = Number.isFinite(min) ? (min + max) / 2 : 0
  return { x: scenarioBusX(layout) + SCENARIO_GAP, y: center - SCENARIO_NODE_HEIGHT / 2 }
}
