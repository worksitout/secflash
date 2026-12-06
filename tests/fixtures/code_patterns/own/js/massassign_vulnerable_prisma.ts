// Sample for own-js-massassign (Prisma): the whole request body is the record's data.
import express from 'express'
import { PrismaClient } from '@prisma/client'

const prisma = new PrismaClient()
const app = express()

app.post('/users', async (req, res) => {
  res.json(await prisma.user.create({ data: req.body })) // expect: own-js-massassign
})
