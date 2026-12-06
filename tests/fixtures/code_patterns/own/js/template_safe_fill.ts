// Careful sample for own-js-template-fill: the template is filled only with escaped text or text
// written here, and the stored name goes in as a local when rendering.
// Uses: express, pug. Used by: tests/test_own_rules.py.
import fs from 'fs/promises'
import pug from 'pug'

export async function profile (req, res) {
  const user = await Users.findByPk(req.session.userId)
  const name = user.name
  let template = await fs.readFile('views/profile.pug', { encoding: 'utf-8' })
  template = template.replace(/_title_/g, encode(config.title))
  template = template.replace(/_name_/g, '#{name}')
  const fn = pug.compile(template)
  res.send(fn({ name }))
  const note = name.replace(/\s+/g, sep)
  res.set('X-Note', note)
}
