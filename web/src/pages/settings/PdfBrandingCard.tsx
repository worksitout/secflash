// Settings → Advanced → Report PDFs (admins only): the name and logo in a report PDF's header and
// the paper size. The logo is a PNG of at most 200 KB; the server checks the file again and
// refuses anything else. With no name and no logo the PDF shows SecFlash's own name.
// Uses: hooks-pdf, ui/*, sonner, lib/utils. Used by: pages/settings/AdvancedTab.
import { useRef, useState } from 'react'
import { toast } from 'sonner'
import {
  type PdfBranding,
  usePdfBranding,
  useSavePdfBranding,
  useSavePdfLogo,
} from '@/api/hooks-pdf'
import { CardSkeleton } from '@/components/skeletons'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader, CardTitle } from '@/components/ui/card'
import { Input, Label } from '@/components/ui/input'
import { Select } from '@/components/ui/select'
import { errorText } from '@/lib/utils'

export const LOGO_MAX_BYTES = 200_000
const NAME_MAX = 60

/** A file's bytes as base64 (what the API takes). */
function toBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader()
    reader.onload = () => resolve(String(reader.result).split(',')[1] ?? '')
    reader.onerror = () => reject(new Error('The file could not be read.'))
    reader.readAsDataURL(file)
  })
}

function Logo({ data }: { data: PdfBranding }) {
  const save = useSavePdfLogo()
  const picker = useRef<HTMLInputElement>(null)
  const onError = (e: unknown) => toast.error(errorText(e))

  async function pick(file: File | undefined) {
    if (!file) return
    if (file.type !== 'image/png') return toast.error('The logo must be a PNG file.')
    if (file.size > LOGO_MAX_BYTES) return toast.error('The logo is at most 200 KB.')
    save.mutate(await toBase64(file), { onSuccess: () => toast.success('Logo saved'), onError })
  }

  return (
    <div className="space-y-1.5">
      <Label htmlFor="pdf-logo">Logo</Label>
      <div className="flex items-center gap-3">
        {data.logo && (
          // The PDF's page is white, so the preview is too, whatever the theme.
          <span className="flex h-14 items-center rounded-md border border-line bg-paper px-3">
            <img src={data.logo} alt="Logo in the PDF header" className="max-h-10 max-w-[200px]" />
          </span>
        )}
        <input
          ref={picker}
          id="pdf-logo"
          type="file"
          accept="image/png"
          className="sr-only"
          onChange={(e) => {
            void pick(e.target.files?.[0])
            e.target.value = ''
          }}
        />
        <Button
          type="button"
          variant="secondary"
          disabled={save.isPending}
          onClick={() => picker.current?.click()}
        >
          {data.logo ? 'Replace' : 'Upload a PNG'}
        </Button>
        {data.logo && (
          <Button
            type="button"
            variant="ghost"
            disabled={save.isPending}
            onClick={() =>
              save.mutate(null, { onSuccess: () => toast.success('Logo removed'), onError })
            }
          >
            Remove
          </Button>
        )}
        <span className="text-xs text-muted">PNG, up to 200 KB</span>
      </div>
    </div>
  )
}

function BrandingForm({ data }: { data: PdfBranding }) {
  const save = useSavePdfBranding()
  const [name, setName] = useState(data.name)
  const [paper, setPaper] = useState(data.paper)
  const dirty = name.trim() !== data.name || paper !== data.paper

  return (
    <Card>
      <CardHeader>
        <CardTitle>Report PDFs</CardTitle>
      </CardHeader>
      <CardBody className="space-y-5">
        <form
          className="flex items-end gap-3"
          onSubmit={(e) => {
            e.preventDefault()
            save.mutate(
              { name: name.trim(), paper },
              {
                onSuccess: () => toast.success('Saved'),
                onError: (err) => toast.error(errorText(err)),
              },
            )
          }}
        >
          <div className="space-y-1.5">
            <Label htmlFor="pdf-name">Name in the PDF header</Label>
            <Input
              id="pdf-name"
              className="w-72"
              maxLength={NAME_MAX}
              placeholder="SecFlash"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="pdf-paper">Paper</Label>
            <Select
              id="pdf-paper"
              className="w-32"
              value={paper}
              onValueChange={(v) => setPaper(v as PdfBranding['paper'])}
            >
              <option value="a4">A4</option>
              <option value="letter">Letter</option>
            </Select>
          </div>
          <Button type="submit" disabled={!dirty || save.isPending}>
            Save
          </Button>
        </form>
        <Logo data={data} />
      </CardBody>
    </Card>
  )
}

export function PdfBrandingCard() {
  const q = usePdfBranding()
  if (q.isLoading) return <CardSkeleton lines={3} />
  if (!q.data)
    return <p className="text-sm text-muted">{errorText(q.error, 'Could not load the setting')}</p>
  return <BrandingForm data={q.data} />
}
