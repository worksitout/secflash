// SetupPage (/setup): first-run admin account with two-factor. Only works while there are no users.
// Uses: EnrolForm, api client, react-query. Used by: src/App.tsx routes.
import { useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Navigate, useNavigate } from 'react-router'
import { api, call } from '@/api/client'
import { useSetupState } from '@/api/hooks'
import { AuthLayout } from './AuthLayout'
import { EnrolForm } from './EnrolForm'

export default function SetupPage() {
  const state = useSetupState()
  const qc = useQueryClient()
  const navigate = useNavigate()
  // The intro belongs to step 1; steps 2 and 3 have their own line.
  const [step, setStep] = useState(1)

  if (state.data && !state.data.needs_setup) return <Navigate to="/login" replace />

  return (
    <AuthLayout
      title="Set up SecFlash"
      intro={
        step === 1
          ? 'Create the admin account. Two-factor login is required for every account.'
          : undefined
      }
    >
      <EnrolForm
        onStep={setStep}
        submit={(body) => call(api.POST('/api/auth/setup', { body }))}
        onFinished={() => {
          void qc.invalidateQueries({ queryKey: ['setup'] })
          void qc.invalidateQueries({ queryKey: ['me'] })
          navigate('/', { replace: true })
        }}
      />
    </AuthLayout>
  )
}
