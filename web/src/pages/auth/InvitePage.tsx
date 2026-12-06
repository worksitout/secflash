// InvitePage (/invite/:token): join through an invite link (same steps as setup, as a normal user).
// Uses: EnrolForm, api client. Used by: src/App.tsx routes.
import { useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useNavigate, useParams } from 'react-router'
import { api, call } from '@/api/client'
import { AuthLayout } from './AuthLayout'
import { EnrolForm } from './EnrolForm'

export default function InvitePage() {
  const { token = '' } = useParams()
  const qc = useQueryClient()
  const navigate = useNavigate()
  // The intro belongs to step 1; steps 2 and 3 have their own line.
  const [step, setStep] = useState(1)
  return (
    <AuthLayout
      title="Join SecFlash"
      intro={
        step === 1 ? 'You were invited. Create your account with two-factor login.' : undefined
      }
    >
      <EnrolForm
        onStep={setStep}
        submit={(body) => call(api.POST('/api/auth/invites/accept', { body: { ...body, token } }))}
        onFinished={() => {
          void qc.invalidateQueries({ queryKey: ['me'] })
          navigate('/', { replace: true })
        }}
      />
    </AuthLayout>
  )
}
