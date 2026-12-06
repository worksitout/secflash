// Sample for own-js-zipslip: archive entries are written to disk under their own names.
const fs = require('fs')
const path = require('path')
const unzipper = require('unzipper')
const AdmZip = require('adm-zip')

function unpack(file, target) {
  fs.createReadStream(file)
    .pipe(unzipper.Parse())
    .on('entry', (entry) => {
      entry.pipe(fs.createWriteStream(path.join(target, entry.path))) // expect: own-js-zipslip
    })
}

function unpackAll(file, target) {
  for (const item of new AdmZip(file).getEntries()) {
    const out = path.join(target, item.entryName)
    fs.writeFileSync(out, item.getData()) // expect: own-js-zipslip
  }
}
