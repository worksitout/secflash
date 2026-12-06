// Sample for own-js-xxe: libxml told to replace entities, which loads outside files.
const express = require('express')
const libxmljs = require('libxmljs')

const app = express()

app.post('/orders', (req, res) => {
  const doc = libxmljs.parseXml(req.body, { noent: true, noblanks: true }) // expect: own-js-xxe
  res.json({ id: doc.get('//id').text() })
})
