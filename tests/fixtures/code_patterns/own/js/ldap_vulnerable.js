// Sample for own-js-ldap: text from the request becomes part of an LDAP search filter. The
// search is run by a directory helper in another file, so the text is reported where it is built.
const express = require('express')
const directory = require('./directory')

const app = express()

app.get('/people', async (req, res) => {
  const who = req.query.who || ''
  const filter = `(&(objectClass=person)(|(uid=${who})(cn=helpdesk)))` // expect: own-js-ldap
  res.json(await directory.search(filter))
})

app.get('/mail', async (req, res) => {
  res.json(await directory.search('(mail=' + req.query.mail + ')')) // expect: own-js-ldap
})
