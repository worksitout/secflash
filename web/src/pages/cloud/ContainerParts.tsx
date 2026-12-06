// ContainerParts: the Cloud page's two Containers parts. DockerfileIssues: what the code scan found
// in the repo's Dockerfiles and compose files, as the usual one-line issue rows a page at a time
// (Load more). BaseImages: the base images those Dockerfiles build on, one row per image that opens
// its packages (BaseImageRow). containerCounts splits what there is to fix between the two, and
// imagesState says the images' state. Each part's heading (CloudGroup) names it.
// Uses: hooks-cloud (types), BaseImageRow, IssueRow, loadMore, ui/card. Used by: CloudSections.
import type { CloudOverview, GroupState } from '@/api/hooks-cloud'
import { IssueRow } from '@/components/IssueRow'
import { Card } from '@/components/ui/card'
import { useLoadMore } from '@/components/useLoadMore'
import { BaseImageRow } from './BaseImageRow'

type Group = CloudOverview['containers']

const TO_FIX = new Set(['critical', 'medium'])

/** What there is to fix in the files and in the base images, and the files' worst severity. */
export function containerCounts(group: Group) {
  const fileIssues = group.issues.filter((i) => TO_FIX.has(i.severity))
  const inFiles = fileIssues.length
  return {
    inFiles,
    inImages: Math.max(0, group.to_fix - inFiles),
    filesWorst: fileIssues.some((i) => i.severity === 'critical') ? 'critical' : 'medium',
  }
}

export function filesState(group: Group): GroupState {
  if (containerCounts(group).inFiles) return 'issues'
  return group.files ? 'clear' : 'nothing'
}

export function imagesState(group: Group): GroupState {
  if (group.images.length === 0) return 'nothing'
  if (containerCounts(group).inImages > 0) return 'issues'
  return group.images.some((i) => i.state === 'scanned') ? 'clear' : 'not_checked'
}

export function DockerfileIssues({ group, showApp }: { group: Group; showApp: boolean }) {
  const { shown, footer } = useLoadMore(group.issues, true)
  if (!group.issues.length) return null
  return (
    <Card className="overflow-hidden">
      {shown.map((issue) => (
        <IssueRow key={issue.id} issue={issue} showApp={showApp} />
      ))}
      {footer}
    </Card>
  )
}

export function BaseImages({ group, showApp }: { group: Group; showApp: boolean }) {
  return (
    <Card className="divide-y divide-line overflow-hidden">
      {group.images.map((image) => (
        <BaseImageRow key={`${image.app_id}:${image.file}`} image={image} showApp={showApp} />
      ))}
    </Card>
  )
}
