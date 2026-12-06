// The "Issue codes" docs page body: the intro, then each group and code range with every code in
// it: the code (its anchor, /docs/issue-codes#SF-SEC-307), its title, its OWASP Top 10 category
// chips (or "No OWASP category" with the reason on hover), what it means, why it matters and how
// to fix it where we wrote that (steps, the fix per stack in tabs, when it may be a false alarm,
// references); last the OWASP Top 10 section, each category with its codes. The code in the
// address is scrolled to and marked.
// Uses: lib/issueCodes, report/Codes (OwaspChip), codes/CodeGuide, content (headings, numbers),
// docs/prose. Used by: DocsReader.
import { useMemo } from 'react'
import { Link } from 'react-router'
import { CodeRefs, codeSamples, FalseAlarm, StackExamples } from '@/components/codes/CodeGuide'
import { AttackChip, OwaspChip } from '@/components/report/Codes'
import {
  CODE_GROUPS,
  codeHref,
  codesInOwasp,
  ISSUE_CODES,
  type IssueCode,
  OWASP_CATEGORIES,
  OWASP_EDITION,
  rangeId,
} from '@/lib/issueCodes'
import { cn } from '@/lib/utils'
import { blockNumbers, type DocGroup } from './content'
import { ISSUE_CODES_DOC, OWASP_SECTION } from './content/reference/issueCodes'
import { DocHeader, Para, proseClass, SectionHeading } from './prose'

function Code({ c, marked }: { c: IssueCode; marked: boolean }) {
  const samples = codeSamples(c)
  return (
    <article
      id={c.code}
      data-code={c.code}
      aria-current={marked ? 'location' : undefined}
      className={cn(
        'scroll-mt-8 border-t border-line py-4 first:border-t-0',
        marked && '-mx-3 rounded-md bg-accent-surface px-3',
      )}
    >
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <code className="rounded-sm border border-line bg-raised px-1.5 py-px font-mono text-[0.8125rem] font-semibold text-fg">
          {c.code}
        </code>
        <span className="text-[0.9375rem] font-semibold">{c.name}</span>
        <span className="ml-auto flex items-center gap-1.5" data-owasp-cell>
          {c.owasp.map((id) => (
            <OwaspChip key={id} id={id} cwe={c.cwe} />
          ))}
          {c.attack.map((id) => (
            <AttackChip key={id} id={id} />
          ))}
          {!c.owasp.length && c.owasp_none && (
            <span className="text-xs text-muted" title={`No OWASP category: ${c.owasp_none}`}>
              No OWASP category
            </span>
          )}
        </span>
      </div>
      <p className={cn('mt-1.5', proseClass)}>{c.meaning}</p>
      {c.why && c.why !== c.meaning && !c.why.startsWith(c.meaning) && (
        <p className={cn('mt-1', proseClass)}>{c.why}</p>
      )}
      {c.steps.length > 0 && (
        <>
          <div className="mt-2.5 text-xs font-semibold tracking-[0.06em] text-info-text uppercase">
            How to fix
          </div>
          <ol className="mt-1 ml-5 list-decimal space-y-1 text-[0.9375rem] leading-[1.7] text-prose marker:font-mono marker:text-info-text">
            {c.steps.map((s) => (
              <li key={s}>{s}</li>
            ))}
          </ol>
        </>
      )}
      {samples.length > 0 && (
        <div className="mt-2.5 max-w-3xl">
          <StackExamples samples={samples} />
        </div>
      )}
      <FalseAlarm text={c.false_alarm} className="mt-2" />
      {c.refs.length > 0 && (
        <div className="mt-2">
          <CodeRefs refs={c.refs} />
        </div>
      )}
    </article>
  )
}

export function IssueCodesArticle({ marked, group }: { marked: string | null; group?: DocGroup }) {
  const page = ISSUE_CODES_DOC
  const intro = page.blocks[0]
  const nums = blockNumbers(page.blocks)
  const bySub = useMemo(() => {
    const m = new Map<string, IssueCode[]>()
    for (const c of ISSUE_CODES) {
      const g = CODE_GROUPS.find((x) => x.key === c.group)!
      const id = rangeId(g.code, c.subgroup)
      m.set(id, [...(m.get(id) ?? []), c])
    }
    return m
  }, [])
  return (
    <article>
      <DocHeader group={group} title={page.label} summary={page.summary} />
      <section>
        <SectionHeading id={intro.id} level={2} num={nums[intro.id]} first>
          {intro.title}
        </SectionHeading>
        {intro.paras?.map((p) => (
          <Para key={p} text={p} />
        ))}
      </section>
      {CODE_GROUPS.map((g) => (
        <section key={g.code}>
          <SectionHeading id={`group-${g.code}`} level={2} num={nums[`group-${g.code}`]}>
            {g.name}{' '}
            <span className="font-mono text-base font-semibold text-muted">SF-{g.code}</span>
          </SectionHeading>
          {[{ number: 0, name: 'Other' }, ...g.subgroups].map((s) => {
            const id = rangeId(g.code, s.number)
            const codes = bySub.get(id) ?? []
            if (!codes.length) return null
            const block = page.blocks.find((b) => b.id === id)
            return (
              <section key={id}>
                <SectionHeading id={id} level={3} num={nums[id]}>
                  {block?.title ?? `Other ${g.name.toLowerCase()} findings`}
                </SectionHeading>
                {codes.map((c) => (
                  <Code key={c.code} c={c} marked={c.code === marked} />
                ))}
              </section>
            )
          })}
        </section>
      ))}
      <OwaspSection num={nums[OWASP_SECTION]} />
    </article>
  )
}

/** "OWASP Top 10": what the labels are, then each category with the codes labelled with it. */
function OwaspSection({ num }: { num?: string }) {
  const block = ISSUE_CODES_DOC.blocks.find((b) => b.id === OWASP_SECTION)!
  return (
    <section>
      <SectionHeading id={OWASP_SECTION} level={2} num={num}>
        {block.title}
      </SectionHeading>
      {block.paras?.map((p) => (
        <Para key={p} text={p} />
      ))}
      <dl className="mt-4">
        {OWASP_CATEGORIES.map((cat) => {
          const codes = codesInOwasp(cat.id)
          return (
            <div
              key={cat.id}
              id={`owasp-${cat.id}`}
              data-owasp-category={cat.id}
              className="scroll-mt-8 border-t border-line py-3 first:border-t-0"
            >
              <dt className="flex flex-wrap items-baseline gap-x-3">
                <code className="rounded-sm border border-line bg-raised px-1.5 py-px font-mono text-[0.8125rem] font-semibold text-term">
                  {cat.id}:{OWASP_EDITION}
                </code>
                <span className="text-[0.9375rem] font-semibold">{cat.name}</span>
                <a
                  href={cat.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-xs text-info-text underline decoration-info-line underline-offset-2 hover:decoration-current"
                >
                  On owasp.org
                </a>
              </dt>
              <dd className={cn('mt-1.5', proseClass)}>
                {codes.length ? (
                  codes.map((c, i) => (
                    <span key={c.code}>
                      {i > 0 && ', '}
                      <Link
                        to={codeHref(c.code)}
                        className="font-mono text-[0.8125rem] text-info-text no-underline hover:underline"
                        title={c.name}
                      >
                        {c.code}
                      </Link>
                    </span>
                  ))
                ) : (
                  <>No SecFlash check finds issues in this category yet.</>
                )}
              </dd>
            </div>
          )
        })}
      </dl>
    </section>
  )
}
