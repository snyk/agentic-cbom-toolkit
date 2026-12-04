import { memo } from 'react'
import { BaseEdge, getSmoothStepPath, type Edge, type EdgeProps } from '@xyflow/react'

/** Edge from a hit leaf to the scenario node, routed through a shared vertical bus at `busX`. */
export type ScenarioEdgeType = Edge<{ busX: number }, 'scenarioBus'>

function ScenarioEdgeImpl({
  id,
  sourceX,
  sourceY,
  sourcePosition,
  targetX,
  targetY,
  targetPosition,
  data,
}: EdgeProps<ScenarioEdgeType>) {
  const [path] = getSmoothStepPath({
    sourceX,
    sourceY,
    sourcePosition,
    targetX,
    targetY,
    targetPosition,
    borderRadius: 8,
    centerX: data?.busX,
  })
  return <BaseEdge id={id} path={path} interactionWidth={0} />
}

export const ScenarioEdge = memo(ScenarioEdgeImpl)
