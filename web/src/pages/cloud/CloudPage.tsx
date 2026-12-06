// CloudPage (/cloud): is where the app runs set up safely? Its parts sit in a second sidebar
// (CloudSections): what the code scan read in the repos (setup files, what the repos use and
// don't have, containers), the connected hosting accounts and the servers, each with its state at
// a glance. The parts come from one read; the hosting accounts are read on their own as before, so
// Run check keeps polling, and a finished check refreshes the parts.
// Uses: hooks-cloud, CloudSections, PageHeader, QueryError, SectionNav (SIDE_WIDTH), skeletons.
// Used by: src/App.tsx routes.
import { cloudStamp, useCloud, useCloudOverview } from '@/api/hooks-cloud'
import { PageHeader } from '@/components/PageHeader'
import { QueryError } from '@/components/QueryError'
import { SIDE_WIDTH } from '@/components/SectionNav'
import { CardSkeleton } from '@/components/skeletons'
import { CloudSections } from './CloudSections'

/** Whether rows from more than one app are in view, so each says which app it belongs to. */
function severalApps(names: (string | undefined)[]): boolean {
  return new Set(names.filter(Boolean)).size > 1
}

export function CloudPage() {
  const cloud = useCloud()
  const overview = useCloudOverview(cloudStamp(cloud.data))
  if (cloud.isLoading || overview.isLoading) return <CardSkeleton lines={4} />
  if (!cloud.data) return <QueryError query={cloud} what="cloud accounts" />
  if (!overview.data) return <QueryError query={overview} what="the Cloud page" />
  const { setup_files, containers } = overview.data
  const showApp = severalApps([
    ...setup_files.parts.flatMap((p) => [
      ...p.issues.map((i) => i.app_name),
      ...p.files.map((f) => f.app_name),
    ]),
    ...containers.issues.map((i) => i.app_name),
    ...containers.images.map((i) => i.app_name),
  ])
  return (
    <div className={SIDE_WIDTH}>
      <PageHeader title="Cloud" />
      <CloudSections overview={overview.data} providers={cloud.data} showApp={showApp} />
    </div>
  )
}
