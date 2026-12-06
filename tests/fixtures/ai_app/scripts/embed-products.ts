// Fixture: a one-off script that embeds product texts. Never run.
import OpenAI from 'openai'

const openai = new OpenAI()

export async function embed(input: string[]) {
  return openai.embeddings.create({ model: 'text-embedding-3-small', input })
}
