// AppSettingsPage (/apps/:id/settings): every app setting in six sections, one readable column
// with a sticky section list on the left in its own panel. General (name and address, project,
// monitoring with Pause, Alerts mute, Duplicate app), Scanning (schedule and ports, pages, scope, repo, issue tracker, GitHub
// issues, pull request reviews and repo scope, API files, load test defaults, custom request header), Previews
// (patterns, the app's previews, New preview; on a preview: whose it is), Test login (ZAP's
// account and the two accounts of the logged-in visit), Email and
// domain (DKIM selectors, the DMARC reports mailbox) and Danger zone (Delete app). Leaving with unsaved edits in any block
// asks first (lib/unsaved). A repo-only app (no website) keeps only what applies to a repo:
// General, Scanning's schedule, repo, issue tracker and repo scope, and Danger zone.
// Uses: AppAddress (appLabel), settingsLayout, AppSettingsBlocks, GithubIssuesBlock, PullRequestReviewBlock, IssueTrackerBlock, PagesCard, ScopeCard, RepoScopeCard,
// DeepScanSettings, TestAccountsBlock, DmarcMailboxBlock, CustomHeaderBlock, ConsentButtonsBlock, PreviewsBlock, AlertsMuteBlock, lib/unsaved. A member may change General's
// name and project and the DKIM selectors, and make previews; every other block is admins only
// (AdminFieldset locks it, the API refuses it: app.services.roles).
// Used by: src/App.tsx routes.
import { AdminFieldset } from '@/components/AdminOnly'
import { appLabel } from '@/components/AppAddress'
import { PageHeader } from '@/components/PageHeader'
import { UnsavedGuard } from '@/lib/unsaved'
import { useHashScroll } from '@/lib/useHashScroll'
import { AlertsMuteBlock } from './AlertsMuteBlock'
import { useAppContext } from './AppLayout'
import {
  DeleteBlock,
  DkimBlock,
  DuplicateBlock,
  MonitoringBlock,
  NameBlock,
  ProjectBlock,
  RepoBlock,
  ScheduleBlock,
} from './AppSettingsBlocks'
import { ApiFilesBlock, LoadDefaultsBlock, TestLoginBlock } from './DeepScanSettings'
import { GithubIssuesBlock } from './GithubIssuesBlock'
import { IssueTrackerBlock, savedTracker } from './IssueTrackerBlock'
import { ConsentButtonsBlock } from './ConsentButtonsBlock'
import { CustomHeaderBlock } from './CustomHeaderBlock'
import { DeployHookBlock } from './DeployHookBlock'
import { DmarcMailboxBlock } from './DmarcMailboxBlock'
import { HourlyChecksBlock } from './HourlyChecksBlock'
import { UploadsBlock } from './UploadsBlock'
import { PagesCard } from './PagesCard'
import { PreviewListBlock, PreviewOfBlock, PreviewPatternsBlock } from './PreviewsBlock'
import { PullRequestReviewBlock } from './PullRequestReviewBlock'
import { RepoScopeCard } from './RepoScopeCard'
import { ScopeCard } from './ScopeCard'
import { SettingsNav, SettingsSection } from './settingsLayout'
import { TestAccountsBlock } from './TestAccountsBlock'

export const SECTIONS: [string, string][] = [
  ['general', 'General'],
  ['scanning', 'Scanning'],
  ['previews', 'Previews'],
  ['test-login', 'Test login'],
  ['email-domain', 'Email and domain'],
  ['danger', 'Danger zone'],
]
/** The sections a repo-only app has: the rest are about a website. */
const REPO_ONLY_SECTIONS = new Set(['general', 'scanning', 'danger'])

export default function AppSettingsPage() {
  const app = useAppContext()
  useHashScroll(true)
  // Each block keeps its own form state; keys reset them when another app opens.
  const k = (name: string) => `${name}-${app.id}`
  const site = Boolean(app.url)
  const sections = site ? SECTIONS : SECTIONS.filter(([id]) => REPO_ONLY_SECTIONS.has(id))

  return (
    <UnsavedGuard>
      <div className="max-w-5xl">
        <PageHeader title="App settings" subtitle={appLabel(app)} />
        <div className="flex items-start gap-8">
          <SettingsNav sections={sections} />
          <div className="max-w-2xl min-w-0 flex-1 space-y-10 pb-16">
            <SettingsSection id="general" title="General">
              <NameBlock key={k('name')} app={app} />
              <ProjectBlock key={k('project')} app={app} />
              <AdminFieldset>
                <MonitoringBlock app={app} />
              </AdminFieldset>
              {site && (
                <AdminFieldset>
                  <HourlyChecksBlock app={app} />
                </AdminFieldset>
              )}
              <AdminFieldset>
                <AlertsMuteBlock key={k('alerts-mute')} app={app} />
              </AdminFieldset>
              <DuplicateBlock app={app} />
            </SettingsSection>

            <SettingsSection id="scanning" title="Scanning">
              <AdminFieldset>
                <ScheduleBlock key={k('schedule')} app={app} />
              </AdminFieldset>
              {site && (
                <AdminFieldset>
                  <PagesCard key={k('pages')} app={app} />
                </AdminFieldset>
              )}
              {site && (
                <AdminFieldset>
                  <ScopeCard key={k('scope')} app={app} />
                </AdminFieldset>
              )}
              <AdminFieldset>
                <RepoBlock key={`${k('repo')}-${app.repo ?? ''}`} app={app} />
              </AdminFieldset>
              <UploadsBlock key={k('uploads')} app={app} />
              <AdminFieldset>
                <IssueTrackerBlock key={`${k('tracker')}-${app.issue_tracker}`} app={app} />
              </AdminFieldset>
              {savedTracker(app) === 'github' && (
                <AdminFieldset>
                  <GithubIssuesBlock
                    key={`${k('gh-issues')}-${app.repo ?? ''}-${app.issues_repo ?? ''}`}
                    app={app}
                  />
                </AdminFieldset>
              )}
              <AdminFieldset>
                <PullRequestReviewBlock key={`${k('pr-review')}-${app.repo ?? ''}`} app={app} />
              </AdminFieldset>
              {site && (
                <AdminFieldset>
                  <DeployHookBlock key={k('deploy-hook')} app={app} />
                </AdminFieldset>
              )}
              {app.repo && (
                <AdminFieldset>
                  <RepoScopeCard key={`${k('repo-scope')}-${app.repo}`} app={app} />
                </AdminFieldset>
              )}
              {site && (
                <>
                  <AdminFieldset>
                    <ApiFilesBlock key={k('api')} app={app} />
                  </AdminFieldset>
                  <AdminFieldset>
                    <LoadDefaultsBlock key={k('load')} app={app} />
                  </AdminFieldset>
                  <AdminFieldset>
                    <CustomHeaderBlock key={k('custom-header')} app={app} />
                  </AdminFieldset>
                  <AdminFieldset>
                    <ConsentButtonsBlock key={k('consent-buttons')} app={app} />
                  </AdminFieldset>
                </>
              )}
            </SettingsSection>

            {site && (
              <>
                <SettingsSection id="previews" title="Previews">
                  {app.parent_id != null ? (
                    <PreviewOfBlock app={app} />
                  ) : (
                    <>
                      <AdminFieldset>
                        <PreviewPatternsBlock key={k('preview-patterns')} app={app} />
                      </AdminFieldset>
                      <PreviewListBlock key={k('previews')} app={app} />
                    </>
                  )}
                </SettingsSection>

                <SettingsSection id="test-login" title="Test login">
                  <AdminFieldset>
                    <TestLoginBlock key={k('login')} app={app} />
                  </AdminFieldset>
                  <AdminFieldset>
                    <TestAccountsBlock key={k('test-accounts')} app={app} />
                  </AdminFieldset>
                </SettingsSection>

                <SettingsSection id="email-domain" title="Email and domain">
                  <DkimBlock key={k('dkim')} app={app} />
                  <AdminFieldset>
                    <DmarcMailboxBlock key={k('dmarc-mailbox')} app={app} />
                  </AdminFieldset>
                </SettingsSection>
              </>
            )}

            <SettingsSection id="danger" title="Danger zone">
              <AdminFieldset>
                <DeleteBlock app={app} />
              </AdminFieldset>
            </SettingsSection>
          </div>
        </div>
      </div>
    </UnsavedGuard>
  )
}
