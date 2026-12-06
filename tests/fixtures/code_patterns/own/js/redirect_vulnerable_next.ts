// Sample for own-js-redirect (Next.js): a query value is the redirect's address.
import { NextRequest, NextResponse } from 'next/server'

export function GET(request: NextRequest) {
  const next = request.nextUrl.searchParams.get('next') ?? '/'
  return NextResponse.redirect(new URL(next, request.url)) // expect: own-js-redirect
}
