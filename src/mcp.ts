import { createInterface } from 'node:readline'
import { pathToFileURL } from 'node:url'
import { audit, triageVex } from './engine/index'
import { object } from './engine/parse'

const properties = {sbom:{type:'object',description:'CycloneDX or SPDX JSON'},vex:{type:'object',description:'Optional OpenVEX document'}}
const tools = [
  {name:'audit_sbom_compliance',description:'Score the seven NTIA fields and audit supply-chain policies.',inputSchema:{type:'object',properties,required:['sbom']}},
  {name:'triage_sbom_vex',description:'Check vulnerability status, justification and remediation in CycloneDX or OpenVEX.',inputSchema:{type:'object',properties,anyOf:[{required:['sbom']},{required:['vex']}]}}
]
export function rpc(line: string) {
  let msg: Record<string,unknown>
  try { msg = object(JSON.parse(line)) } catch { return {jsonrpc:'2.0',id:null,error:{code:-32700,message:'Parse error'}} }
  if (msg.id === undefined) return
  const envelope = {jsonrpc:'2.0',id:msg.id}
  let result: unknown
  try {
    const params = object(msg.params ?? {})
    switch (msg.method) {
      case 'initialize': {
        const supported = ['2024-11-05','2025-03-26','2025-06-18','2025-11-25']
        result = {protocolVersion:supported.find(v => v === params.protocolVersion) ?? '2025-11-25',capabilities:{tools:{}},serverInfo:{name:'sbomvuln',version:'1.0.0'}}
        break
      }
      case 'ping': result = {}; break
      case 'tools/list': result = {tools}; break
      case 'tools/call': {
        const {sbom,vex} = object(params.arguments)
        if (!tools.some(t => t.name === params.name) || (sbom === undefined && vex === undefined)) throw new Error('Invalid tool or arguments')
        const report = params.name === 'audit_sbom_compliance' ? audit(sbom,vex) : triageVex(vex,sbom)
        result = {content:[{type:'text',text:JSON.stringify(report)}]}
        break
      }
      default: return {...envelope,error:{code:-32601,message:'Method not found'}}
    }
  } catch (err) { return {...envelope,error:{code:-32602,message:err instanceof Error ? err.message : 'Invalid input'}} }
  return {...envelope,result}
}
export function startMcp() {
  createInterface({input:process.stdin,crlfDelay:Infinity}).on('line',line => {
    const response = rpc(line)
    if (response) process.stdout.write(JSON.stringify(response)+'\n')
  })
}
if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) startMcp()
