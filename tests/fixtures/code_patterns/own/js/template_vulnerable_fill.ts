// Sample for own-js-template-fill: the profile page's pug text is filled with the stored name by
// replace() and then compiled, so a name like #{...} runs on the server.
// Uses: express, pug. Used by: tests/test_own_rules.py.
import fs from 'fs/promises'
import pug from 'pug'

export async function profile (req, res) {
  const user = await Users.findByPk(req.session.userId)
  const name = user.name
  let template = await fs.readFile('views/profile.pug', { encoding: 'utf-8' })
  template = template.replace(/_name_/g, name) // expect: own-js-template-fill
  template = template.replace(/_title_/g, encode(config.title))
  const fn = pug.compile(template)
  res.send(fn())
}
