// Fixture for the code pattern scan (not real code): shell commands and code built from strings.
// Uses: child_process. Used by: tests/test_code_patterns.py.
const { exec, execSync } = require('child_process')

function backup(dir) {
  exec('tar -czf backup.tgz ' + dir)
  execSync(`rm -rf ${dir}/tmp`)
  exec('ls -l') // fine: constant command
}

function calc(expr, body) {
  const f = new Function('a', body)
  return eval(expr) + f(1)
}

const SLOW = /^(a+)+$/

module.exports = { backup, calc, SLOW }
