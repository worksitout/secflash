// BaseImageRow: one base image on the Cloud page, as Threats shows a package: the worst severity,
// the image with its operating system, the Dockerfile and stage that name it, how many packages
// and holes, and how many are exploited in the wild. Clicking the row opens its packages, worst
// first, each with the version that fixes it and its advisories as links (a library baked into
// the image also says what kind it is and where in the image it sits); a long list shows the
// first few with the shared list footer. When a newer tag was read too and has fewer holes, the
// row names the best one and the opened part lists each with its count. An image that wasn't
// read says why, plainly, and one with no holes says so; neither opens.
// Uses: hooks-cloud (types), ListFooter, report/Codes (CodeChip), monitoring/ThreatTags,
// ui/button, lucide-react, react-router, lib/utils. Used by: ContainerParts.
import { ChevronDown, CircleCheck, Minus } from 'lucide-react'
import { useId, useState } from 'react'
import { Link } from 'react-router'
import type { BaseImage, ImagePackage } from '@/api/hooks-cloud'
import { ListFooter } from '@/components/ListFooter'
import { CodeChip } from '@/components/report/Codes'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import { SeverityTag, ThreatTags } from '@/pages/monitoring/ThreatTags'

const FIRST_PACKAGES = 8
const SHOWN_ADVISORIES = 4
const CODE = 'SF-CLD-911'
// The first column: as wide as the widest severity badge, so every row's name starts in line.
const LEAD = 'flex w-[5.25rem] shrink-0'
const MONO = 'font-mono text-table'

const count = (n: number, one: string, many = `${one}s`) =>
  `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`

function PackageRow({ pkg }: { pkg: ImagePackage }) {
  const more = pkg.advisories - Math.min(pkg.top.length, SHOWN_ADVISORIES)
  return (
    <li className="flex items-start gap-3 py-2.5">
      <span className={LEAD}>
        <SeverityTag severity={pkg.severity} />
      </span>
      <div className="min-w-0 flex-1 text-body">
        <div className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
          <span className={MONO}>
            {pkg.name} {pkg.version}
          </span>
          {pkg.kind && <span className="text-muted">{pkg.kind}</span>}
          <span className="text-muted">
            {pkg.fixed_version ? (
              <>
                Fixed in <span className={MONO}>{pkg.fixed_version}</span>
              </>
            ) : (
              'Fixed in different versions per hole'
            )}
          </span>
        </div>
        <p className="mt-0.5 flex flex-wrap gap-x-3 text-meta text-muted">
          {pkg.top.slice(0, SHOWN_ADVISORIES).map((a) =>
            a.link ? (
              <a key={a.id} href={a.link} target="_blank" rel="noreferrer" className="font-mono">
                {a.id}
              </a>
            ) : (
              <span key={a.id} className="font-mono">
                {a.id}
              </span>
            ),
          )}
          {more > 0 && <span>and {more} more</span>}
        </p>
        {pkg.path && <p className="mt-0.5 break-all font-mono text-meta text-muted">{pkg.path}</p>}
      </div>
      <div className="flex shrink-0 flex-col items-end gap-1.5">
        <ThreatTags counted exploited={pkg.exploited} epss={null} noFix={0} />
        <span className="text-meta text-muted">{count(pkg.advisories, 'hole')}</span>
      </div>
    </li>
  )
}

function Packages({ image }: { image: BaseImage }) {
  const [all, setAll] = useState(false)
  const shown = all ? image.top : image.top.slice(0, FIRST_PACKAGES)
  return (
    <div>
      <ul aria-label={`Packages in ${image.image}`} className="divide-y divide-line">
        {shown.map((pkg) => (
          <PackageRow key={`${pkg.kind} ${pkg.name} ${pkg.version}`} pkg={pkg} />
        ))}
      </ul>
      {image.packages > shown.length && (
        <ListFooter count={`Showing ${shown.length} of ${count(image.packages, 'package')}`}>
          {!all && image.top.length > shown.length && (
            <Button variant="secondary" size="sm" onClick={() => setAll(true)}>
              <ChevronDown aria-hidden />
              Show more
            </Button>
          )}
        </ListFooter>
      )}
    </div>
  )
}

const capital = (text: string) => text.charAt(0).toUpperCase() + text.slice(1)

function NewerTags({ image }: { image: BaseImage }) {
  return (
    <ul aria-label={`Newer tags of ${image.image}`} className="space-y-1 text-body">
      {image.newer.map((tag) => (
        <li key={tag.image} className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
          <span className={MONO}>{tag.image}</span>
          <span className="text-muted">
            {tag.os && `${capital(tag.os)} · `}
            {tag.advisories ? count(tag.advisories, 'hole') : 'No known holes'} ·{' '}
            {tag.fewer.toLocaleString('en-US')} fewer
          </span>
        </li>
      ))}
    </ul>
  )
}

function Where({ image, showApp }: { image: BaseImage; showApp: boolean }) {
  return (
    <p className="mt-1 text-meta text-muted">
      <span className="font-mono">{image.file}</span>
      {image.stage && ` · ${image.stage}`}
      {showApp && ` · ${image.app_name}`}
    </p>
  )
}

export function BaseImageRow({ image, showApp }: { image: BaseImage; showApp: boolean }) {
  const [open, setOpen] = useState(false)
  const panel = useId()
  const read = image.state === 'scanned'
  const holes = read && image.packages > 0
  const best = holes ? image.newer[0] : undefined
  const name = (
    <>
      <span className="font-mono">{image.image}</span>
      {image.os && (
        <span className="font-normal text-muted">
          {' · '}
          {capital(image.os)}
        </span>
      )}
    </>
  )
  return (
    <article aria-label={image.image}>
      <div className={cn('relative flex items-start gap-3 px-5 py-4', holes && 'hover:bg-hover')}>
        <span className={cn(LEAD, 'relative z-10 mt-0.5')}>
          {holes ? (
            <SeverityTag severity={image.severity} />
          ) : read ? (
            <CircleCheck className="size-4 text-ok" aria-hidden />
          ) : (
            <Minus className="size-4 text-muted" aria-hidden />
          )}
        </span>
        <div className="min-w-0 flex-1">
          <h4 className="font-sans text-body font-semibold">
            {holes ? (
              <button
                type="button"
                aria-expanded={open}
                aria-controls={panel}
                onClick={() => setOpen(!open)}
                className="cursor-pointer text-left after:absolute after:inset-0"
              >
                {name}
              </button>
            ) : (
              name
            )}
          </h4>
          <Where image={image} showApp={showApp} />
          {best && (
            <p className="mt-1 text-meta text-muted">
              <span className="font-mono">{best.image}</span> has{' '}
              {best.fewer.toLocaleString('en-US')} fewer
            </p>
          )}
          {!read && (
            <p className="mt-1 text-body text-muted">
              {image.state === 'refused' ? 'Not read. ' : 'Couldn’t check. '}
              {image.reason}
            </p>
          )}
        </div>
        <div className="relative z-10 flex shrink-0 flex-col items-end gap-2">
          {holes && <ThreatTags counted exploited={image.exploited} epss={null} noFix={0} />}
          {holes && (
            <span className="pointer-events-none flex items-center gap-1 text-meta text-muted">
              {count(image.packages, 'package')} · {count(image.advisories, 'hole')}
              <ChevronDown
                className={cn('size-4 transition-transform', open && 'rotate-180')}
                aria-hidden
              />
            </span>
          )}
          {read && !holes && (
            <span className="text-meta text-muted">No packages with known holes</span>
          )}
        </div>
      </div>
      {open && holes && (
        <div id={panel} className="space-y-3 border-t border-line bg-well px-5 py-4">
          <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-meta text-muted">
            <CodeChip code={CODE} />
            <span>Operating system packages with a fix</span>
            {image.end_of_life && <span>This release no longer gets fixes</span>}
            {image.issue_id != null && (
              <Link to={`/issues/${image.issue_id}`} className="text-fg">
                Open issue
              </Link>
            )}
          </div>
          {best ? (
            <>
              <p className="text-body">
                Change <span className={MONO}>FROM</span> to{' '}
                <span className={MONO}>{best.image}</span> and rebuild.
              </p>
              <NewerTags image={image} />
            </>
          ) : (
            <p className="text-body">
              Move <span className={MONO}>FROM</span> to a newer tag of this image and rebuild.
            </p>
          )}
          <Packages image={image} />
        </div>
      )}
    </article>
  )
}
