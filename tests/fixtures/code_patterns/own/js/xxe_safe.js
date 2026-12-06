// Careful version: entities are left alone.
const express = require('express')
const libxmljs = require('libxmljs')

const app = express()

app.post('/orders', (req, res) => {
  const doc = libxmljs.parseXml(req.body, { noent: false, nonet: true })
  res.json({ id: doc.get('//id').text() })
})
