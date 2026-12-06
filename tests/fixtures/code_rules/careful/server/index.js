const express = require('express')
const rateLimit = require('express-rate-limit')
const OpenAI = require('openai')
const { requireUser } = require('./auth')

const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY })
const app = express()
app.use(express.json())

const loginLimiter = rateLimit({ windowMs: 60_000, max: 5 })

app.post('/api/summarize', requireUser, async (req, res) => {
  const out = await openai.chat.completions.create({
    model: 'gpt-4o-mini',
    messages: [{ role: 'user', content: req.body.text }],
  })
  res.json(out)
})

app.post('/contact', async (req, res) => {
  await transporter.sendMail({ to: process.env.CONTACT_TO, subject: 'Contact', text: req.body.text })
  res.json({ ok: true })
})

app.post('/login', loginLimiter, async (req, res) => {
  const { email, password } = req.body
  const user = await findUser(email)
  if (!user || !(await check(password, user.hash))) return res.status(401).end()
  res.json({ token: sign(user) })
})

app.listen(3000)
