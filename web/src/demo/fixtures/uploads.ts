// The demo's uploaded files: Harbor Docs has no GitHub repo, so its code was uploaded as a zip
// twice; both files were deleted when their scans ended. The other apps have none.
// Uses: demo/fixtures (time, world), api/uploads. Used by: demo/routes.
import type { Upload } from '@/api/uploads'
import { daysAgo } from './time'
import { DOCS } from './world'

const ROWS: Upload[] = [
  {
    id: 2,
    app_id: DOCS,
    scan_id: null,
    kind: 'repo_zip',
    filename: 'harbor-docs-main.zip',
    size_bytes: 4_820_000,
    sha256: '9f2c61d0a7b34e5f8c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f60718293a4b5c6d7',
    state: 'scanned',
    created_at: daysAgo(3),
    deleted_at: daysAgo(3),
  },
  {
    id: 1,
    app_id: DOCS,
    scan_id: null,
    kind: 'repo_zip',
    filename: 'harbor-docs.zip',
    size_bytes: 4_610_000,
    sha256: '1b3d5f79a2c4e6f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f70',
    state: 'scanned',
    created_at: daysAgo(31),
    deleted_at: daysAgo(31),
  },
]

export const uploadsOf = (appId: number): Upload[] => ROWS.filter((u) => u.app_id === appId)
