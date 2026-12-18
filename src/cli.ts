#!/usr/bin/env bun
import { readFileSync } from 'node:fs'
import { parseArgs } from 'node:util'
import { audit, fails, levels } from './engine/index'
import { formats, render } from './engine/output'
import { startMcp } from './mcp'

const usage = `sbomvuln check <sbom.json|-> [--format ${formats.join('|')}] [--fail-on low|medium|high|critical|none] [--vex openvex.json] [--compare other.json]
sbomvuln score <sbom.json|->
sbomvuln mcp`
try {
  const {positionals:[command,file,...extra],values} = parseArgs({allowPositionals:true, options:{
    format:{type:'string',default:'text'},'fail-on':{type:'string',default:'high'},vex:{type:'string'},compare:{type:'string'},help:{type:'boolean',short:'h'}
  }})
  if (values.help || !command) console.log(usage)
  else if (command === 'mcp') startMcp()
  else {
    if (!file || extra.length || !['check','score'].includes(command)) throw new Error(usage)
    const threshold = levels.find(l => l === values['fail-on'])
    if (!threshold && values['fail-on'] !== 'none') throw new Error('Invalid --fail-on threshold')
    const result = audit(readFileSync(file === '-' ? 0 : file,'utf8'),values.vex && readFileSync(values.vex,'utf8'),values.compare && readFileSync(values.compare,'utf8'))
    if (command === 'score') console.log(`${result.score}%`)
    else {
      console.log(render(result,values.format!,file))
      if (threshold && fails(result.findings,threshold)) process.exitCode = 1
    }
  }
} catch (err) {
  console.error('sbomvuln:',err instanceof Error ? err.message.replace(/[\r\n]/g,' ') : 'Invalid input')
  process.exitCode = 2
}
