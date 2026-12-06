// RecoveryCodes: shows the ten one-time recovery codes once, with Copy all, Download (a .txt) and
// Done. Done waits until the codes were copied, downloaded or ticked as saved, because they are
// never shown again.
// Uses: CodeBlock (CopyButton), ui/button, lucide-react. Used by: EnrolForm (setup and invite),
// Settings > Account.
import { Download } from 'lucide-react'
import { useState } from 'react'
import { CopyButton } from '@/components/CodeBlock'
import { Button } from '@/components/ui/button'

function download(codes: string[]) {
  const text = `SecFlash recovery codes\nEach code works once.\n\n${codes.join('\n')}\n`
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }))
  const a = document.createElement('a')
  a.href = url
  a.download = 'secflash-recovery-codes.txt'
  a.click()
  URL.revokeObjectURL(url)
}

export function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const [saved, setSaved] = useState(false)
  return (
    <div className="space-y-4">
      <p className="text-sm text-muted">
        Each code works once if you lose your authenticator app. They are shown only now.
      </p>
      <ul className="grid grid-cols-2 gap-x-6 gap-y-2 rounded-md border border-line bg-raised p-4 font-mono text-sm">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
      <div className="flex gap-2" onClickCapture={() => setSaved(true)}>
        <CopyButton text={codes.join('\n')} label="Copy all" />
        <Button variant="secondary" size="sm" type="button" onClick={() => download(codes)}>
          <Download />
          Download
        </Button>
      </div>
      <label className="flex cursor-pointer items-center gap-2.5 text-sm">
        <input
          type="checkbox"
          className="size-4 accent-brand"
          checked={saved}
          onChange={(e) => setSaved(e.target.checked)}
        />
        I saved these codes somewhere safe
      </label>
      <Button onClick={onDone} disabled={!saved} className="w-full">
        Done
      </Button>
    </div>
  )
}
