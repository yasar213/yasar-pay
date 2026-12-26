"""Build the authenticated, single-module API deployment without credentials."""
from pathlib import Path
import json,base64
root=Path(__file__).resolve().parents[1]
assets={}
for name in ['index.html','sw.js','manifest.webmanifest','icon-180.png','icon-512.png']:
 assets['/'+name]={'data':base64.b64encode((root/'public'/name).read_bytes()).decode(),'type':'image/png' if name.endswith('.png') else {'index.html':'text/html; charset=utf-8','sw.js':'application/javascript','manifest.webmanifest':'application/manifest+json'}[name]}
source=(root/'src/worker.mjs').read_text().replace('export default {async fetch','const app = {async fetch')
source+='\nconst bundledAssets='+json.dumps(assets)+';\n'+'''const assetBinding={async fetch(request){const u=new URL(request.url);const a=bundledAssets[u.pathname==='/'?'/index.html':u.pathname];if(!a)return new Response('Not found',{status:404});if(!['GET','HEAD'].includes(request.method))return new Response('Method not allowed',{status:405});return new Response(request.method==='HEAD'?null:Uint8Array.from(atob(a.data),c=>c.charCodeAt(0)),{headers:{'Content-Type':a.type}});}};
export default {fetch(request,env){return app.fetch(request,{...env,ASSETS:assetBinding});}};'''
print(json.dumps(source))
