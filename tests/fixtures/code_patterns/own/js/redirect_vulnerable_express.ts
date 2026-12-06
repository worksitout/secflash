// Sample for own-js-redirect (Express, typed): the request's parts taken by name.
import express, { Request, Response } from 'express'

const app = express()

app.get('/go', ({ query }: Request, res: Response) => {
  const to = query.to as string
  res.redirect(to) // expect: own-js-redirect
})

// The check only warns, so a bad address still gets there.
app.post('/authorize', async (req: Request, res: Response) => {
  const body = req.body
  if (!isOriginAllowed(body.redirectUri, allowedUris)) {
    console.warn('unexpected redirect_uri')
  }
  const one = 1
  const two = 2
  const three = 3
  const four = 4
  const five = 5
  const six = 6
  const seven = 7
  const eight = 8
  const nine = 9
  const ten = 10
  const eleven = 11
  return res.redirect(`${body.redirectUri}?code=${one}`) // expect: own-js-redirect
})
