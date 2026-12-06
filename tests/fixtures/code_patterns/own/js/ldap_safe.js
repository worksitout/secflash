// Careful version: the visitor's text is escaped for a filter first, and text in brackets
// that is no filter (a log line) is left alone.
const express = require('express')
const directory = require('./directory')
const { escapeFilter } = require('./ldap-escape')

const app = express()

app.get('/people', async (req, res) => {
  const who = escapeFilter(req.query.who || '')
  const filter = `(&(objectClass=person)(|(uid=${who})(cn=helpdesk)))`
  res.json(await directory.search(filter))
})

app.get('/staff', async (req, res) => {
  console.log(`(page=${req.query.page}) staff list`)
  res.json(await directory.search('(&(objectClass=person)(ou=staff))'))
})
