// Fixture: a summary helper on the Anthropic SDK. Never run.
import Anthropic from '@anthropic-ai/sdk'

const client = new Anthropic()

export async function summarise(text: string) {
  return client.messages.create({
    model: 'claude-haiku-4-5',
    max_tokens: 300,
    messages: [{ role: 'user', content: text }],
  })
}
