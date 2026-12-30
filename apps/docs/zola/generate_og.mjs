#!/usr/bin/env node
/**
 * Generate per-page 1200x630 Open Graph PNG cards for every route in routes.toml.
 *
 * Each card filename carries a deterministic 10-char SHA-256 content hash of its
 * template version + page metadata (`og/<slug>.<hash10>.png`). Editing a page's
 * title/description or bumping OG_TEMPLATE_VERSION produces a fresh filename,
 * removes stale PNGs, and updates `og-manifest.json` so social crawlers and CDNs
 * automatically invalidate old previews.
 *
 * Usage:
 *   node apps/docs/zola/generate_og.mjs [--force] [--only /docs,/docs/quickstart] [--site]
 */

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import process from "node:process";

export const OG_TEMPLATE_VERSION = 3;
const WIDTH = 1200;
const HEIGHT = 630;

const SITE_ROOT = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(SITE_ROOT, "../../..");
const ROUTES_PATH = join(SITE_ROOT, "routes.toml");
const MANIFEST_PATH = join(SITE_ROOT, "og-manifest.json");
const OG_DIR = join(SITE_ROOT, "static/og");
const SITE_SHARE_PNG_PATH = join(REPO_ROOT, "packages/codewire-design/assets/share-1200x630.png");
const WORDMARK_PATH = join(SITE_ROOT, "static/codewire-wordmark.svg");
const FONTS_DIR = join(REPO_ROOT, "crates/codewire-dashboard-web/assets/fonts");

const SITE_SHARE_TAGLINE = "Infrastructure for AI agents and their humans.";

// Render one 1200x630 Warm Gold Grazing macro silicon wafer backdrop per run so
// every OG card shares the exact homepage material without re-running WebGL per page.
function renderWaferBackdropHtml() {
  return `<!doctype html>
<html><head><meta charset="utf-8"><style>*{margin:0;padding:0}html,body,canvas{width:${WIDTH}px;height:${HEIGHT}px;display:block;overflow:hidden;background:#09090b}</style></head>
<body><canvas id="c" width="${WIDTH}" height="${HEIGHT}"></canvas><script>
const cv = document.getElementById("c");
const gl = cv.getContext("webgl", { alpha: false, antialias: false, preserveDrawingBuffer: true });
if (gl) {
  gl.getExtension("OES_standard_derivatives");
  const vs = "attribute vec2 aPos;varying vec2 vUv;void main(){vUv=aPos*0.5+0.5;gl_Position=vec4(aPos,0.0,1.0);}";
  const fs = \`#extension GL_OES_standard_derivatives : enable
precision highp float;
varying vec2 vUv;
uniform vec2 uRes;
vec3 spectral(float x){vec3 c=clamp(abs(mod(x*6.0+vec3(0.0,4.0,2.0),6.0)-3.0)-1.0,0.0,1.0);c=c*c*(3.0-2.0*c);c.g*=0.82;return mix(vec3(dot(c,vec3(0.299,0.587,0.114))),c,0.72);}
float fresnelSi(float ndotv,float f0){return f0+(1.0-f0)*pow(1.0-clamp(ndotv,0.0,1.0),5.0);}
float filteredSin(float phase,float blurBoost){float fw=max(fwidth(phase),0.001)*(1.0+blurBoost*3.8);return sin(phase)*exp(-0.18*fw*fw);}
float boxMask(vec2 p,vec2 c,vec2 b,float aa){vec2 d=abs(p-c)-b;float sd=length(max(d,0.0))+min(max(d.x,d.y),0.0);return smoothstep(aa,-aa,sd);}
struct DieSample{float inDie;float bevel;float goldPad;float copperRail;float gratingAmt;float gratingAxis;float gratingPitch;float height;float blockTone;};
DieSample sampleDie(vec2 u,float blur){
  DieSample s;
  float aa=max(0.0018,(fwidth(u.x)+fwidth(u.y))*(0.75+blur*2.2));
  vec2 ad=abs(u);
  float dieSD=max(ad.x-0.462,ad.y-0.462);
  s.inDie=smoothstep(aa*1.4,-aa*1.4,dieSD);
  s.bevel=smoothstep(0.011+aa,0.0,abs(dieSD+0.003));
  float sealSD=abs(max(ad.x-0.448,ad.y-0.448));
  float sealRing=smoothstep(0.0035+aa,0.0005,sealSD)*s.inDie;
  float padBand=smoothstep(0.014,0.006,abs(max(ad.x,ad.y)-0.428))*s.inDie;
  float along=(ad.x>ad.y)?u.y:u.x;
  float padCell=fract((along+0.5)*26.0)-0.5;
  float padMask=smoothstep(0.28+aa*10.0,0.16,abs(padCell))*padBand*smoothstep(0.41,0.38,min(ad.x,ad.y));
  float inner=smoothstep(0.405+aa,0.400-aa,max(ad.x,ad.y));
  float sramL=boxMask(u,vec2(-0.315,0.00),vec2(0.072,0.365),aa);
  float sramR=boxMask(u,vec2(0.315,0.00),vec2(0.072,0.365),aa);
  float phyTop=boxMask(u,vec2(0.000,0.32),vec2(0.215,0.052),aa);
  float phyBot=boxMask(u,vec2(0.000,-0.32),vec2(0.215,0.052),aa);
  vec2 cu=abs(u)-vec2(0.112,0.125);
  float coreCluster=boxMask(cu,vec2(0.0),vec2(0.092,0.105),aa);
  vec2 subCore=fract((u+0.5)*vec2(12.0,10.0))-0.5;
  float subBus=smoothstep(0.055,0.015,min(0.5-abs(subCore.x),0.5-abs(subCore.y)));
  vec2 sramSub=fract((u+0.5)*vec2(16.0,24.0))-0.5;
  float sramDiv=smoothstep(0.06,0.015,min(0.5-abs(sramSub.x),0.5-abs(sramSub.y)));
  float busX=smoothstep(0.009+aa,0.002,abs(u.x))+smoothstep(0.008+aa,0.002,abs(abs(u.x)-0.228));
  float busY=smoothstep(0.009+aa,0.002,abs(u.y))+smoothstep(0.008+aa,0.002,abs(abs(u.y)-0.252));
  float powerBus=clamp(max(busX,busY),0.0,1.0)*inner;
  float gAxis=0.25,gPitch=1.08,gAmt=0.28*inner,tone=0.35;
  if(coreCluster>0.01){float quad=step(0.0,u.x*u.y);gAxis=mix(gAxis,quad,coreCluster);gPitch=mix(gPitch,1.24+0.14*quad,coreCluster);gAmt=mix(gAmt,0.72*(1.0-subBus*0.65),coreCluster);tone=mix(tone,0.68,coreCluster);}
  float sram=max(sramL,sramR);
  if(sram>0.01){gAxis=mix(gAxis,0.0,sram);gPitch=mix(gPitch,0.86,sram);gAmt=mix(gAmt,0.95*(1.0-sramDiv*0.55),sram);tone=mix(tone,0.85,sram);}
  float phy=max(phyTop,phyBot);
  if(phy>0.01){gAxis=mix(gAxis,1.0,phy);gPitch=mix(gPitch,1.48,phy);gAmt=mix(gAmt,0.64,phy);tone=mix(tone,0.58,phy);}
  float ridgeX=filteredSin(u.x*420.0,blur);
  float ridgeY=filteredSin(u.y*420.0,blur);
  float microRidge=mix(ridgeX,ridgeY,gAxis)*gAmt;
  float fineTrace=filteredSin(u.x*130.0,blur)*filteredSin(u.y*130.0,blur)*0.35;
  float inStreet=1.0-s.inDie;
  float streetTick=step(0.45,fract((abs(u.x)>abs(u.y)?u.y:u.x)*32.0))*smoothstep(0.008,0.002,abs(max(ad.x,ad.y)-0.484))*inStreet;
  s.goldPad=clamp(padMask+sealRing*0.55+streetTick*0.38,0.0,1.0);
  s.copperRail=clamp(powerBus*0.85+subBus*coreCluster*0.35,0.0,1.0);
  s.gratingAmt=gAmt*(1.0-powerBus*0.85);
  s.gratingAxis=gAxis;s.gratingPitch=gPitch;s.blockTone=tone;
  s.height=s.inDie*0.012+s.goldPad*0.005+s.copperRail*0.003+microRidge*0.0018+fineTrace*0.0012*inner;
  return s;
}
vec3 cleanroomEnv(vec3 R){
  float ry=max(0.0,R.y);
  float panel1=smoothstep(0.55,0.92,R.y)*smoothstep(0.52,0.08,abs(R.x-0.22));
  float panel2=smoothstep(0.28,0.72,R.y)*smoothstep(0.44,0.06,abs(R.x+0.52));
  float panel3=smoothstep(0.10,0.42,R.y)*smoothstep(0.32,0.04,abs(R.z+0.65))*0.55;
  float horizon=pow(1.0-abs(R.y),5.0)*0.35;
  vec3 bg=mix(vec3(0.010,0.012,0.017),vec3(0.055,0.064,0.088),ry);
  bg+=vec3(1.00,0.91,0.78)*panel1*1.55;
  bg+=vec3(0.62,0.76,0.98)*panel2*0.95;
  bg+=vec3(1.00,0.91,0.78)*panel3*0.65;
  bg+=vec3(0.28,0.38,0.58)*horizon;
  return bg;
}
void main(){
  vec2 ndc=(vUv-0.5)*2.0;
  float aspect=uRes.x/uRes.y;
  vec3 camPos=vec3(0.04,1.52,-0.98);
  vec3 camFwd=normalize(vec3(0.04,0.0,0.22)-camPos);
  vec3 camRight=normalize(cross(vec3(-0.14,1.0,0.0),camFwd));
  vec3 camUp=normalize(cross(camFwd,camRight));
  vec3 rd=normalize(camFwd+camRight*(ndc.x*aspect*0.56)+camUp*(ndc.y*0.56));
  float tHit=-camPos.y/min(-0.001,rd.y);
  vec3 hit=camPos+rd*tHit;
  float focalDist=abs(hit.z-0.25)*0.32+abs(hit.x)*0.06;
  float dofBlur=smoothstep(0.18,1.35,focalDist);
  vec2 gridP=hit.xz/vec2(0.68,0.54);
  vec2 localU=fract(gridP)-0.5;
  DieSample s=sampleDie(localU,dofBlur);
  float eps=0.0016*(1.0+dofBlur*2.5);
  DieSample sx=sampleDie(localU+vec2(eps,0.0),dofBlur);
  DieSample sz=sampleDie(localU+vec2(0.0,eps),dofBlur);
  vec3 N=normalize(vec3((s.height-sx.height)/eps*0.38,1.0,(s.height-sz.height)/eps*0.38));
  vec3 V=normalize(-rd);
  vec3 R=reflect(-V,N);
  float ndotv=clamp(dot(N,V),0.0,1.0);
  vec3 L1=normalize(vec3(0.52,0.82,0.18));
  vec3 L2=normalize(vec3(-0.62,0.74,0.42));
  vec3 axisVec=mix(vec3(1.0,0.0,0.0),vec3(0.0,0.0,1.0),s.gratingAxis);
  float lam1=fract(s.gratingPitch*abs(dot(L1,axisVec)+dot(V,axisVec))*0.78+0.14);
  float lam2=fract(s.gratingPitch*abs(dot(L2,axisVec)+dot(V,axisVec))*0.72+0.58);
  float lobe1=pow(clamp(dot(N,normalize(L1+V)),0.0,1.0),6.0);
  float lobe2=pow(clamp(dot(N,normalize(L2+V)),0.0,1.0),8.0)*0.65;
  vec3 diffCol=spectral(lam1)*lobe1+spectral(lam2)*lobe2;
  diffCol=mix(diffCol,diffCol*vec3(1.18,0.94,0.74),0.52);
  vec3 env=cleanroomEnv(R);
  float F=fresnelSi(ndotv,0.34);
  vec3 dieCol=vec3(0.018,0.021,0.028)*(0.45+0.55*s.blockTone)+env*F*0.92;
  dieCol+=diffCol*s.gratingAmt*0.56*(1.0-dofBlur*0.38);
  vec3 H1=normalize(L1+V);
  dieCol+=vec3(1.0,0.93,0.80)*pow(max(0.0,dot(N,H1)),96.0)*0.95;
  float specMetal=pow(max(0.0,dot(N,H1)),36.0);
  dieCol=mix(dieCol,vec3(0.82,0.55,0.36)*(0.35+0.65*env.b+specMetal*0.9),s.copperRail*0.78);
  dieCol=mix(dieCol,vec3(0.96,0.77,0.38)*(0.45+0.70*env.b+specMetal*1.2),s.goldPad*0.92);
  vec3 col=mix(vec3(0.008,0.009,0.013)+env*0.12,dieCol,s.inDie);
  col+=vec3(0.95,0.82,0.58)*s.bevel*(0.20+0.45*specMetal);
  col=mix(vec3(0.015,0.018,0.024),col,mix(0.35,1.0,smoothstep(5.8,1.2,tHit)));
  col*=mix(0.76,1.0,smoothstep(1.55,0.35,length(ndc*vec2(0.85,1.0))));
  col=(col*(2.51*col+0.03))/(col*(2.43*col+0.59)+0.14);
  col=pow(clamp(col,0.0,1.0),vec3(1.0/1.04));
  col*=mix(0.30,1.0,smoothstep(0.0,0.68,vUv.y));
  gl_FragColor=vec4(col,1.0);
}\`;
  const mk=(t,s)=>{const sh=gl.createShader(t);gl.shaderSource(sh,s);gl.compileShader(sh);return sh;};
  const p=gl.createProgram();gl.attachShader(p,mk(gl.VERTEX_SHADER,vs));gl.attachShader(p,mk(gl.FRAGMENT_SHADER,fs));gl.linkProgram(p);gl.useProgram(p);
  const b=gl.createBuffer();gl.bindBuffer(gl.ARRAY_BUFFER,b);gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([-1,-1,1,-1,-1,1,-1,1,1,-1,1,1]),gl.STATIC_DRAW);
  const loc=gl.getAttribLocation(p,"aPos");gl.enableVertexAttribArray(loc);gl.vertexAttribPointer(loc,2,gl.FLOAT,false,0,0);
  gl.uniform2f(gl.getUniformLocation(p,"uRes"),${WIDTH},${HEIGHT});
  gl.drawArrays(gl.TRIANGLES,0,6);
  gl.finish();
}
</script></body></html>`;
}

function slugFor(canonical) {
  if (canonical === "/docs") return "index";
  return canonical.replace(/^\/docs\//, "").replaceAll("/", "-");
}

function parseRoutesToml(text) {
  const routes = [];
  let current = null;
  for (const raw of text.splitlines ? text.splitlines() : text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    if (line === "[[routes]]") {
      if (current) routes.push(current);
      current = {};
      continue;
    }
    if (!current) continue;
    const match = line.match(/^([a-z_]+)\s*=\s*"([^"]*)"$/);
    if (match) current[match[1]] = match[2];
  }
  if (current) routes.push(current);
  return routes;
}

function parseFrontMatter(text, sourcePath) {
  const isToml = text.startsWith("+++\n");
  const isYaml = text.startsWith("---\n");
  if (!isToml && !isYaml) {
    throw new Error(`missing front matter in ${sourcePath}`);
  }
  const delim = isToml ? "\n+++\n" : "\n---\n";
  const end = text.indexOf(delim, 4);
  if (end < 0) throw new Error(`unterminated front matter in ${sourcePath}`);
  const block = text.slice(4, end);
  const values = {};
  for (const raw of block.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const sep = isToml ? "=" : ":";
    const idx = line.indexOf(sep);
    if (idx < 0) continue;
    const key = line.slice(0, idx).trim();
    let val = line.slice(idx + 1).trim();
    if (val.startsWith("[")) {
      try {
        values[key] = JSON.parse(val);
      } catch {
        values[key] = val;
      }
    } else if (val.length >= 2 && ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'")))) {
      val = val.startsWith('"') ? JSON.parse(val) : val.slice(1, -1);
      values[key] = val;
    } else {
      values[key] = val;
    }
  }
  return values;
}

export function cardHash({ canonical, title, description }) {
  const payload = JSON.stringify({
    canonical,
    description,
    template_version: OG_TEMPLATE_VERSION,
    title,
  });
  return createHash("sha256").update(payload).digest("hex").slice(0, 10);
}

function escapeHtml(text) {
  return String(text)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function titleFontSize(title) {
  if (title.length <= 22) return 70;
  if (title.length <= 34) return 60;
  return 50;
}

function renderSiteShareCardHtml({ tagline, fonts, wordmarkSvg }) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  @font-face {
    font-family: "Schibsted Grotesk";
    font-style: normal;
    font-weight: 400 900;
    src: url("data:font/woff2;base64,${fonts.sansLatinExt}") format("woff2");
    unicode-range: U+0100-02BA, U+02BD-02C5, U+02C7-02CC, U+02CE-02D7, U+02DD-02FF, U+0304, U+0308, U+0329, U+1D00-1DBF, U+1E00-1E9F, U+1EF2-1EFF, U+2020, U+20A0-20AB, U+20AD-20C0, U+2113, U+2C60-2C7F, U+A720-A7FF;
  }
  @font-face {
    font-family: "Schibsted Grotesk";
    font-style: normal;
    font-weight: 400 900;
    src: url("data:font/woff2;base64,${fonts.sansLatin}") format("woff2");
    unicode-range: U+0000-00FF, U+0131, U+0152-0153, U+02BB-02BC, U+02C6, U+02DA, U+02DC, U+0304, U+0308, U+0329, U+2000-206F, U+20AC, U+2122, U+2191, U+2193, U+2212, U+2215, U+FEFF, U+FFFD;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body {
    width: ${WIDTH}px;
    height: ${HEIGHT}px;
    overflow: hidden;
    background: #000000;
    color: #ffffff;
    font-family: "Schibsted Grotesk", -apple-system, BlinkMacSystemFont, sans-serif;
    -webkit-font-smoothing: antialiased;
    text-rendering: geometricPrecision;
  }
  .card {
    width: ${WIDTH}px;
    height: ${HEIGHT}px;
    background: #000000;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 36px;
    padding: 72px 84px;
  }
  .brand svg {
    display: block;
    height: 76px;
    width: auto;
    color: #ffffff;
  }
  .tagline {
    font-size: 26px;
    font-weight: 400;
    line-height: 1.3;
    letter-spacing: -0.012em;
    color: rgba(255, 255, 255, 0.58);
    text-align: center;
  }
</style>
</head>
<body>
  <div class="card">
    <div class="brand">
      ${wordmarkSvg}
    </div>
    <p class="tagline">${escapeHtml(tagline)}</p>
  </div>
</body>
</html>`;
}

function renderCardHtml({ canonical, title, description, fonts, wordmarkSvg, waferBgDataUrl }) {
  const pathSuffix = canonical || "";
  const titleHtml = String(title)
    .split("\n")
    .map((line) => escapeHtml(line))
    .join("<br>");
  const fontSize = title.includes("\n") ? 64 : titleFontSize(title);
  const bgStyle = waferBgDataUrl
    ? `background: linear-gradient(108deg, rgba(9, 9, 11, 0.94) 0%, rgba(9, 9, 11, 0.86) 48%, rgba(9, 9, 11, 0.50) 78%, rgba(9, 9, 11, 0.30) 100%), linear-gradient(to top, rgba(9, 9, 11, 0.88) 0%, rgba(9, 9, 11, 0) 38%), url("${waferBgDataUrl}") center/cover no-repeat;`
    : `background: #09090b;`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
  @font-face {
    font-family: "Schibsted Grotesk";
    font-style: normal;
    font-weight: 400 900;
    src: url("data:font/woff2;base64,${fonts.sansLatinExt}") format("woff2");
    unicode-range: U+0100-02BA, U+02BD-02C5, U+02C7-02CC, U+02CE-02D7, U+02DD-02FF, U+0304, U+0308, U+0329, U+1D00-1DBF, U+1E00-1E9F, U+1EF2-1EFF, U+2020, U+20A0-20AB, U+20AD-20C0, U+2113, U+2C60-2C7F, U+A720-A7FF;
  }
  @font-face {
    font-family: "Schibsted Grotesk";
    font-style: normal;
    font-weight: 400 900;
    src: url("data:font/woff2;base64,${fonts.sansLatin}") format("woff2");
    unicode-range: U+0000-00FF, U+0131, U+0152-0153, U+02BB-02BC, U+02C6, U+02DA, U+02DC, U+0304, U+0308, U+0329, U+2000-206F, U+20AC, U+2122, U+2191, U+2193, U+2212, U+2215, U+FEFF, U+FFFD;
  }
  @font-face {
    font-family: "Geist Mono";
    font-style: normal;
    font-weight: 100 900;
    src: url("data:font/woff2;base64,${fonts.mono}") format("woff2");
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html, body {
    width: ${WIDTH}px;
    height: ${HEIGHT}px;
    overflow: hidden;
    background: #000000;
    color: #ffffff;
    font-family: "Schibsted Grotesk", -apple-system, BlinkMacSystemFont, sans-serif;
    -webkit-font-smoothing: antialiased;
    text-rendering: geometricPrecision;
  }
  .card {
    width: ${WIDTH}px;
    height: ${HEIGHT}px;
    ${bgStyle}
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    padding: 72px 84px 64px 84px;
  }
  .top {
    display: flex;
    align-items: center;
  }
  .brand svg {
    display: block;
    height: 44px;
    width: auto;
    color: #f5f5f4;
  }
  .body {
    display: flex;
    flex-direction: column;
    gap: 24px;
    max-width: 1020px;
    margin: auto 0;
  }
  h1 {
    font-size: ${fontSize}px;
    font-weight: 600;
    line-height: 1.05;
    letter-spacing: -0.032em;
    color: #ffffff;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }
  .desc {
    font-size: 27px;
    font-weight: 400;
    line-height: 1.38;
    letter-spacing: -0.01em;
    color: rgba(255, 255, 255, 0.72);
    max-width: 880px;
    display: -webkit-box;
    -webkit-line-clamp: 3;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }
  .foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding-top: 24px;
    border-top: 1px solid rgba(255, 255, 255, 0.16);
    font-family: "Geist Mono", monospace;
  }
  .url {
    font-size: 19px;
    color: rgba(255, 255, 255, 0.56);
    letter-spacing: -0.01em;
  }
  .url strong {
    color: #ffffff;
    font-weight: 500;
  }
</style>
</head>
<body>
  <div class="card">
    <header class="top">
      <div class="brand">
        ${wordmarkSvg}
      </div>
    </header>

    <main class="body">
      <h1>${titleHtml}</h1>
      <p class="desc">${escapeHtml(description)}</p>
    </main>

    <footer class="foot">
      <span class="url"><strong>codewire.sh</strong>${escapeHtml(pathSuffix)}</span>
    </footer>
  </div>
</body>
</html>`;
}

function resolveMainCheckoutRoot() {
  try {
    const commonDir = execFileSync("git", ["rev-parse", "--git-common-dir"], {
      cwd: REPO_ROOT,
      encoding: "utf-8",
    }).trim();
    return resolve(REPO_ROOT, commonDir, "..");
  } catch {
    return REPO_ROOT;
  }
}

async function loadPlaywright() {
  const mainRoot = resolveMainCheckoutRoot();
  const roots = mainRoot === REPO_ROOT ? [REPO_ROOT] : [REPO_ROOT, mainRoot];
  const candidates = [process.env.CODEWIRE_PLAYWRIGHT_MODULE];
  for (const root of roots) {
    candidates.push(
      join(root, "node_modules/playwright/index.mjs"),
      join(root, "node_modules/playwright-core/index.mjs"),
    );
    const bunDir = join(root, "node_modules/.bun");
    if (existsSync(bunDir)) {
      for (const entry of readdirSync(bunDir)) {
        if (entry.startsWith("playwright@") || entry.startsWith("playwright-core@")) {
          const pkg = entry.startsWith("playwright-core@") ? "playwright-core" : "playwright";
          candidates.push(join(bunDir, entry, "node_modules", pkg, "index.mjs"));
        }
      }
    }
  }
  candidates.push("playwright", "playwright-core");

  for (const candidate of candidates.filter(Boolean)) {
    try {
      const spec = candidate.startsWith("/") ? pathToFileURL(candidate).href : candidate;
      const mod = await import(spec);
      if (mod?.chromium) return mod.chromium;
    } catch {
      // try next candidate
    }
  }
  throw new Error("Could not locate playwright or playwright-core. Set CODEWIRE_PLAYWRIGHT_MODULE.");
}

function findChromiumExecutable() {
  const candidates = [
    process.env.CODEWIRE_CHROMIUM_BIN,
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome",
  ].filter(Boolean);
  for (const p of candidates) {
    if (existsSync(p)) return p;
  }
  return undefined;
}

async function main() {
  const args = process.argv.slice(2);
  const force = args.includes("--force");
  const renderSite = args.includes("--site");
  const onlyIdx = args.indexOf("--only");
  const onlySet = onlyIdx >= 0 && args[onlyIdx + 1]
    ? new Set(args[onlyIdx + 1].split(",").map((s) => s.trim()).filter(Boolean))
    : null;

  const routes = parseRoutesToml(readFileSync(ROUTES_PATH, "utf-8"));
  if (routes.length === 0) throw new Error("No routes found in routes.toml");

  const fonts = {
    sansLatin: readFileSync(join(FONTS_DIR, "SchibstedGrotesk-latin-5.3.0.woff2")).toString("base64"),
    sansLatinExt: readFileSync(join(FONTS_DIR, "SchibstedGrotesk-latin-ext-5.3.0.woff2")).toString("base64"),
    mono: readFileSync(join(FONTS_DIR, "GeistMono-Variable-1.9.0.woff2")).toString("base64"),
  };

  let wordmarkSvg = readFileSync(WORDMARK_PATH, "utf-8")
    .replace(/<\?xml[^>]*\?>\s*/g, "")
    .replace(/fill="#[^"]*"/g, 'fill="currentColor"')
    .replace(/stroke="#[^"]*"/g, 'stroke="currentColor"');
  if (!wordmarkSvg.includes('fill="currentColor"')) {
    wordmarkSvg = wordmarkSvg.replace("<path ", '<path fill="currentColor" ');
  }

  mkdirSync(OG_DIR, { recursive: true });

  const entries = [];
  for (const route of routes) {
    const canonical = route.canonical;
    const sourcePath = join(SITE_ROOT, route.source);
    const fm = parseFrontMatter(readFileSync(sourcePath, "utf-8"), route.source);
    const title = String(fm.title || "Codewire documentation").trim();
    const description = String(fm.description || "Codewire documentation").trim();
    const hash = cardHash({ canonical, title, description });
    const filename = `${slugFor(canonical)}.${hash}.jpg`;
    entries.push({ canonical, title, description, hash, filename, relFile: `og/${filename}` });
  }

  const toRender = entries.filter((entry) => {
    if (onlySet && !onlySet.has(entry.canonical)) return false;
    if (force) return true;
    return !existsSync(join(OG_DIR, entry.filename));
  });

  if (toRender.length > 0 || renderSite) {
    const chromium = await loadPlaywright();
    const executablePath = findChromiumExecutable();
    const browserEnv = Object.fromEntries(
      Object.entries(process.env).filter(([k, v]) => v !== undefined && k !== "DISPLAY" && k !== "WAYLAND_DISPLAY"),
    );
    const browser = await chromium.launch({
      headless: true,
      executablePath,
      args: ["--enable-unsafe-swiftshader", "--use-gl=angle", "--use-angle=swiftshader"],
      env: browserEnv,
    });
    try {
      const context = await browser.newContext({
        viewport: { width: WIDTH, height: HEIGHT },
        deviceScaleFactor: 1,
        colorScheme: "dark",
      });
      const page = await context.newPage();
      let waferBgDataUrl = "";
      if (toRender.length > 0) {
        await page.setContent(renderWaferBackdropHtml(), { waitUntil: "load" });
        const waferBuf = await page.screenshot({ type: "jpeg", quality: 92, omitBackground: false });
        waferBgDataUrl = `data:image/jpeg;base64,${waferBuf.toString("base64")}`;
      }

      for (const entry of toRender) {
        const html = renderCardHtml({ ...entry, fonts, wordmarkSvg, waferBgDataUrl });
        await page.setContent(html, { waitUntil: "load" });
        await page.evaluate(() => document.fonts.ready);
        await page.screenshot({
          path: join(OG_DIR, entry.filename),
          type: "jpeg",
          quality: 92,
          omitBackground: false,
        });
      }
      if (renderSite) {
        const html = renderSiteShareCardHtml({ tagline: SITE_SHARE_TAGLINE, fonts, wordmarkSvg });
        await page.setContent(html, { waitUntil: "load" });
        await page.evaluate(() => document.fonts.ready);
        await page.screenshot({
          path: SITE_SHARE_PNG_PATH,
          type: "png",
          omitBackground: false,
        });
        console.log(`Site OG card rendered: ${SITE_SHARE_PNG_PATH}`);
      }
    } finally {
      await browser.close();
    }
  }

  // Only prune stale files and rewrite full manifest on full runs (not --only preview runs).
  if (!onlySet) {
    const keepFiles = new Set(entries.map((e) => e.filename));
    let removed = 0;
    for (const existing of readdirSync(OG_DIR)) {
      if ((existing.endsWith(".png") || existing.endsWith(".jpg")) && !keepFiles.has(existing)) {
        rmSync(join(OG_DIR, existing));
        removed += 1;
      }
    }

    const cards = {};
    for (const entry of [...entries].sort((a, b) => a.canonical.localeCompare(b.canonical))) {
      cards[entry.canonical] = {
        file: entry.relFile,
        hash: entry.hash,
        title: entry.title,
        description: entry.description,
      };
    }
    const manifest = {
      schema: 1,
      template_version: OG_TEMPLATE_VERSION,
      width: WIDTH,
      height: HEIGHT,
      cards,
    };
    writeFileSync(MANIFEST_PATH, `${JSON.stringify(manifest, null, 2)}\n`, "utf-8");
    console.log(`OG cards: rendered ${toRender.length}, kept ${entries.length - toRender.length}, removed ${removed} stale; total ${entries.length}`);
  } else {
    console.log(`OG sample cards rendered: ${toRender.map((e) => e.relFile).join(", ")}`);
  }
}

if (fileURLToPath(import.meta.url) === resolve(process.argv[1] || "")) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
