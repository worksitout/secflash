// Code read: the source files the newest code scan read, per language. One bar split by each
// language's share of the files (a chart colour each, in the order of the table), then a table:
// language, share, files and the tools that read it. No repo: a link to App settings.
// Uses: api/hooks-visuals (useCodeRead), visuals/parts (VisualCard, Mark, Nothing), Ago,
// QueryError, skeletons, react-router. Used by: visuals/VisualsPage.
import { Link } from 'react-router'
import { type LanguageRead, useCodeRead } from '@/api/hooks-visuals'
import { Ago } from '@/components/Ago'
import { QueryError } from '@/components/QueryError'
import { CardSkeleton } from '@/components/skeletons'
import { Mark, Nothing, VisualCard } from './parts'

const COLORS = 6

/** The chart colour of the n-th language; past the sixth they share the muted line colour. */
export const colorOf = (n: number) => (n < COLORS ? `var(--chart-${n + 1})` : 'var(--muted)')

function Bar({ languages }: { languages: LanguageRead[] }) {
  return (
    <div
      role="img"
      aria-label={languages.map((l) => `${l.name} ${l.share}%`).join(', ')}
      className="flex h-10 w-full gap-0.5"
    >
      {languages.map((l, n) => (
        <div
          key={l.lang}
          title={`${l.name}: ${l.files} files, ${l.share}%`}
          className="h-full min-w-1 rounded-sm"
          style={{ width: `${l.share}%`, background: colorOf(n) }}
        />
      ))}
    </div>
  )
}

function Table({ languages }: { languages: LanguageRead[] }) {
  return (
    <table className="mt-6 w-full text-left text-sm">
      <thead className="text-xs text-muted">
        <tr>
          <th className="pb-2 font-medium">Language</th>
          <th className="pb-2 font-medium">Share of the files</th>
          <th className="pb-2 font-medium">Files</th>
          <th className="pb-2 font-medium">Read by</th>
        </tr>
      </thead>
      <tbody>
        {languages.map((l, n) => (
          <tr key={l.lang} className="border-t border-line">
            <td className="py-2.5 font-medium">
              <Mark color={colorOf(n)} />
              {l.name}
            </td>
            <td className="py-2.5 tabular-nums">{l.share}%</td>
            <td className="py-2.5 tabular-nums">{l.files.toLocaleString()}</td>
            <td className="py-2.5">{l.read_by.join(', ')}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

export function CodeRead({ appId }: { appId: number }) {
  const query = useCodeRead(appId)
  if (query.isLoading) return <CardSkeleton lines={4} />
  const data = query.data
  if (!data) return <QueryError query={query} what="the code read" />
  return (
    <VisualCard
      title="Code read"
      controls={
        data.scanned_at && (
          <span className="text-meta text-muted">
            Code scan <Ago iso={data.scanned_at} />
          </span>
        )
      }
    >
      {!data.has_code ? (
        <Nothing>
          <Link to={`/apps/${appId}/settings`} className="text-fg underline underline-offset-4">
            Link a repo in App settings
          </Link>
        </Nothing>
      ) : data.languages.length === 0 ? (
        <Nothing>No files read yet</Nothing>
      ) : (
        <>
          <Bar languages={data.languages} />
          <Table languages={data.languages} />
        </>
      )}
    </VisualCard>
  )
}
