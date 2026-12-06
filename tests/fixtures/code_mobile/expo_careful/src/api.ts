export const API_URL = process.env.EXPO_PUBLIC_API_URL!

export async function list() {
  return fetch(`${API_URL}/items`).then((r) => r.json())
}
