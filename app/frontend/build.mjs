import {build} from 'esbuild';
import fs from 'node:fs/promises';
await fs.mkdir('dist/assets',{recursive:true});
await build({entryPoints:['src.tsx'],bundle:true,minify:true,format:'esm',target:'es2020',outfile:'dist/assets/app.js',define:{'process.env.NODE_ENV':'"production"'},legalComments:'eof'});
await fs.copyFile('index.html','dist/index.html');
await fs.copyFile('styles.css','dist/assets/app.css');
await fs.copyFile('node_modules/react/LICENSE','dist/assets/REACT_LICENSE.txt');
await fs.copyFile('node_modules/react-dom/LICENSE','dist/assets/REACT_DOM_LICENSE.txt');
