import {
  coreCapabilities,
  defaultVersions,
  encode,
  parse,
} from "../../packages/core/dist/index.js";

const page = `<!doctype html><html lang="zh"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>xform · 配置工作台</title>
<style>
*{box-sizing:border-box}body{margin:5vh auto;padding:0 5%;max-width:1280px;background:#f5f6f2;color:#18302e;font:16px system-ui}header,nav{display:flex;align-items:center;gap:12px;flex-wrap:wrap}header{justify-content:space-between;border-bottom:1px solid #bbc9c3}h1{font:700 38px monospace;letter-spacing:-2px}small{color:#50716d}main{display:grid;grid-template-columns:1fr 1fr;gap:20px;margin:24px 0}section{min-width:0}textarea,pre{font:14px/1.6 monospace;white-space:pre-wrap;overflow-wrap:anywhere;display:block;border:1px solid #ccd7cf;border-radius:10px;padding:16px;background:white;color:inherit;width:100%;height:36vh;overflow:auto;margin:14px 0}button,select{border:1px solid #becfc6;border-radius:8px;padding:10px;background:white;font:inherit;color:inherit}button{background:#116952;color:white;cursor:pointer;padding:10px 24px}summary{cursor:pointer;padding:12px 0;border-top:1px solid #bbc9c3}#status{font:14px monospace;color:#116952}@media(max-width:720px){main{grid-template-columns:1fr}textarea{height:24vh}}</style>
<header><h1>xform<span style="color:#159576">.</span></h1><small>配置转换工作台 / 01</small></header>
<p>配置会发送到当前 Worker。仅使用虚构数据，IR 和输出含凭证。</p>
<nav><label>输出 <select id="format"><option>sing-box</option><option>mihomo</option><option>xray</option><option>uri</option><option>base64</option></select></label><select aria-label="核心版本" id="version"></select><select aria-label="模式" id="mode"><option>best-effort</option><option>strict</option></select><button id="run">转换 →</button><span id="status" role="status"></span></nav>
<main><section><label>输入配置<textarea spellcheck="false" id="input" placeholder="粘贴 URI、订阅、YAML 或 JSON"></textarea></label></section><section><label>转换结果<textarea readonly id="output"></textarea></label><button id="copy">复制输出</button></section></main>
<details open><summary>诊断信息</summary><pre id="diag"></pre></details><details><summary>查看 IR</summary><pre id="ir"></pre></details>
<script>
const el=id=>document.getElementById(id),versions=${JSON.stringify(coreCapabilities)},defaults=${JSON.stringify(defaultVersions)}
el("format").onchange=()=>el("version").replaceChildren(new Option(defaults[el("format").value]?"默认 "+defaults[el("format").value]:"仅格式",""),...(versions[el("format").value]||[]).map(v=>new Option(v,v)))
el("format").onchange()
el("run").onclick=async()=>{el("run").disabled=true;el("status").textContent="转换中";el("output").value="";el("diag").textContent=el("ir").textContent=""
try{const res=await fetch("/api/convert",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({input:el("input").value,target:el("format").value,version:el("version").value,mode:el("mode").value})})
if(!res.ok)throw Error()
const r=await res.json();el("status").textContent=r.formats.join(", ")+" · "+r.status;el("output").value=r.output||""
el("diag").textContent=JSON.stringify({statistics:r.statistics,diagnostics:r.diagnostics,fields:r.fields},null,2);el("ir").textContent=JSON.stringify(r.ir,null,2)}
catch{el("status").textContent="转换请求失败"}finally{el("run").disabled=false}}
el("copy").onclick=async()=>{try{await navigator.clipboard.writeText(el("output").value);el("status").textContent="已复制"}catch{el("output").select()}}
</script></html>`;
export default {
  async fetch(request) {
    const path = new URL(request.url).pathname;
    if (request.method === "GET" && path === "/")
      return new Response(page, {
        headers: { "content-type": "text/html;charset=utf-8" },
      });
    if (path !== "/api/convert" || request.method !== "POST")
      return new Response(null, { status: 404 });
    try {
      if (!request.headers.get("content-type")?.startsWith("application/json"))
        return new Response(null, { status: 415 });
      const reader = request.body.getReader(),
        decoder = new TextDecoder();
      let size = 0,
        text = "";
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.length;
        if (size > 262144) return new Response(null, { status: 413 });
        text += decoder.decode(value, { stream: true });
      }
      const { input, target, version, mode } = JSON.parse(
        text + decoder.decode(),
      );
      if (
        typeof input !== "string" ||
        !["uri", "base64", "sing-box", "mihomo", "xray"].includes(target) ||
        (version && !(coreCapabilities[target] ?? []).includes(version))
      )
        throw Error();
      const ir = parse(input, { limits: { nodes: 500, decoded: 524288 } });
      const result = encode(
        ir,
        {
          format: target,
          scope: "nodes",
          core: version ? { name: target, version } : undefined,
        },
        { mode: mode === "strict" ? "strict" : "best-effort" },
      );
      return Response.json(
        {
          status: result.status,
          output: result.output,
          diagnostics: result.diagnostics,
          fields: result.fields,
          statistics: result.statistics,
          ir,
          formats: ir.sources[0]?.formats ?? [],
        },
        { headers: { "cache-control": "no-store" } },
      );
    } catch {
      return new Response(null, { status: 400 });
    }
  },
};
