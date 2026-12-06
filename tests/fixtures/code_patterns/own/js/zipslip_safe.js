// Careful version: an entry that would leave the target folder is refused.
const fs = require('fs')
const path = require('path')
const unzipper = require('unzipper')

function unpack(file, target) {
  const root = path.resolve(target)
  fs.createReadStream(file)
    .pipe(unzipper.Parse())
    .on('entry', (entry) => {
      const out = path.resolve(root, entry.path)
      if (!out.startsWith(root + path.sep)) return entry.autodrain()
      entry.pipe(fs.createWriteStream(out))
    })
}

function save(upload, target) {
  fs.writeFileSync(path.join(target, 'upload.zip'), upload.data)
}
