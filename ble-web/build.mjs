import {readFile,writeFile,mkdir} from 'node:fs/promises';
import {resolve,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createRequire} from 'node:module';
import {execFileSync} from 'node:child_process';
const root=dirname(fileURLToPath(import.meta.url));
const tty=resolve(process.env.TTY_REPO||resolve(root,'../../tty'));
const pinned='6264b04a9e3f2dc9d0b1e1d830607a8132efe0cb';
if(execFileSync('git',['-C',tty,'rev-parse','HEAD'],{encoding:'utf8'}).trim()!==pinned)
  throw Error('Use the pinned TTY checkout: '+pinned);
const require=createRequire(resolve(tty,'package.json'));
const {build}=require('esbuild');
const registry=resolve(root,'../providers.production.json');
const out=resolve(root,'dist');await mkdir(out,{recursive:true});
const source=await readFile(resolve(root,'app.mjs'),'utf8');
await build({
  stdin:{contents:source,resolveDir:tty,sourcefile:'esp-ble-web.mjs'},
  plugins:[{name:'esp-ble-local',setup(b){
    b.onResolve({filter:/^\.\/esp-ble-registry\.json$/},()=>({path:registry}));
    b.onResolve({filter:/^\.\/esp-ble-session\.mjs$/},()=>({path:resolve(root,'session.mjs')}));
  }}],
  bundle:true,platform:'browser',target:'es2022',format:'esm',minify:true,
  legalComments:'inline',outfile:resolve(out,'app.js')
});
await writeFile(resolve(out,'index.html'),await readFile(resolve(root,'index.html')));
console.log('Serve '+out+' on HTTPS. No independent backend needed.');
