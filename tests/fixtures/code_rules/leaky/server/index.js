const express = require('express')
const OpenAI = require('openai')

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY })
const app = express()
app.use(express.json())

app.post('/api/summarize', async (req, res) => {
  const out = await openai.chat.completions.create({
    model: 'gpt-4o-mini',
    messages: [{ role: 'user', content: req.body.text }],
  })
  res.json(out)
})

app.post('/login', async (req, res) => {
  const { email, password } = req.body
  const user = await findUser(email)
  if (!user || !(await check(password, user.hash))) return res.status(401).end()
  res.json({ token: sign(user) })
})

app.listen(3000)
