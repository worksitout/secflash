'use client'
export default function Page() {
  localStorage.setItem('token', 'x')
  return fetch('http://api.site.io/items')
}
