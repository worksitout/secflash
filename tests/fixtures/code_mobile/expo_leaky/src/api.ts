export const API = process.env.EXPO_PUBLIC_API_URL ?? 'http://localhost:3000'
export const BACKEND_URL = 'http://api.mycompany.io/v1'

export async function list() {
  return fetch(`${BACKEND_URL}/items`).then((r) => r.json())
}
